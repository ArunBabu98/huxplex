# 04 — Consensus Specification (Q-BFT v1: Tendermint)

> **Normative, 🟢 built at G6** (2026-12-26), written from the code; G6 closed in CI on
> 2026-12-29 (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398)). Q-BFT v1 is Tendermint
> ([Buchman, Kwon, Milosevic, arXiv:1807.04938](https://arxiv.org/abs/1807.04938), Algorithm 1)
> over the phases frozen at G2b, decided by [ADR-0026](../adr/0026-g6-consensus-foundations.md),
> which amends [ADR-0004](../adr/0004-consensus-selection.md) (the v1 commit rule; the DAG mempool
> deferred) and [ADR-0014](../adr/0014-validator-key-management.md) (the `QuorumCert` key). The
> decisions behind each section are the [G6 plan](../18-implementation-plan/08-g6-qbft-consensus.md)'s
> D1–D41, cited where they apply. Signatures and contexts are the
> [cryptography spec](02-cryptography-spec.md)'s; layouts follow
> [01-data-model-and-encoding](01-data-model-and-encoding.md); the ledger a block is checked by
> is [03-hrm-state-transition](03-hrm-state-transition.md); the transport is
> [05-network-wire-protocol](05-network-wire-protocol.md).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). **What is not built** is in
> [§13](#13-what-v1-does-not-build), and nowhere else is it implied.
>
> **Amended by [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)** (accepted
> 2026-12-29): a registration binds a `Transaction` key; causal regression becomes evidence,
> checkable from two headers; evidence is carried in a slashing transaction that burns bonds.
> Where this text and ADR-0027 differ, ADR-0027 governs until G7 rewrites the sections as built.
> Rewritten so far: the causal stamp (§6) and causal-regression evidence (§3.2, §4.3, §10), at
> G7 · S2, with ADR-0027's amendment of 2026-12-29 (the evidence carries no certificate); the
> slash (§10, §13), at G7 · S4.

| Part | Where |
|---|---|
| Layouts: `Vote`, `QuorumCertificate` (frozen at G2b), `ValidatorRegistration`, `ChainSpec`, `Evidence`, `ProposalEnvelope`, `ConsensusMessage`, `BlockRequest`, `BlockResponse` | [`hux-types/src/consensus/`](../../crates/hux-types/src/consensus/) (`vote.rs`, `validator.rs`, `evidence.rs`, `message.rs`); golden vectors in `hux-types/tests/consensus/` |
| The validator set, verification of votes, certificates, proposals and evidence, the message pipeline, the core | [`hux-consensus/src/`](../../crates/hux-consensus/src/) (`set.rs`, `qc.rs`, `pipeline.rs`, `keeper.rs`, `machine.rs`) |
| The signer and its guard; the signer as a process: its socket protocol, server, client and binary | [`hux-signer/src/`](../../crates/hux-signer/src/) (`guard.rs`, `store.rs`, `keygen.rs`; `wire.rs`, `server.rs`, `client.rs`, `main.rs`) |
| The node: engine, driver, consensus store, mempool, metrics | [`hux-node/src/`](../../crates/hux-node/src/) (`engine.rs`, `node.rs`, `store.rs`, `mempool.rs`, `metrics.rs`) |
| The consensus topic and the block protocol | [`hux-network/src/`](../../crates/hux-network/src/) (`block.rs`, `sync.rs`, `node.rs`) |

## 1. Model

- **Validators.** A static set of `n` validators, `1 ≤ n ≤ 256`, fixed by the chain spec (§2.3)
  and listed in `ValidatorId` order. The set changes only with a new chain spec (D6).
- **Faults.** Byzantine threshold `f = ⌊(n − 1) / 3⌋`; a **quorum** is `⌊2n/3⌋ + 1` validators,
  **by count** (v1 has no stake). `n = 4` tolerates one Byzantine validator.
- **Timing.** Partial synchrony: before an unknown global stabilisation time (GST) messages may
  be delayed, dropped, duplicated or reordered and the network partitioned; after it, every
  message between honest validators arrives within a bound Δ. Safety holds always; liveness
  after GST.
- **Authentication.** Every consensus message is an ML-DSA-44 vote under its phase's context
  (§3.1), carried in a transport envelope signed by the sending peer (§9.1). There is no
  unauthenticated consensus traffic.
- **Mempool.** Linear, one per node (§9.6). The DAG mempool of ADR-0004 is deferred (§13).
- **Algorithm.** Tendermint, classic `n ≥ 3f + 1`, **no fast path** (D1). The core is ours: a
  pure state machine transcribed from Algorithm 1, each transition citing its line (D2, §5).

## 2. Identity, keys and the validator set

### 2.1 Who a validator is

**`ValidatorId = SHAKE-256(identity_pk)[..32]`**, over the validator's SLH-DSA-128s `Identity`
key, as `PeerId` is derived from the transport key (D3). It never changes when vote keys rotate.

### 2.2 Which key signs a vote: epochs

A vote carries no key index (frozen at G2b), so its key follows from chain data and its height:

- vote keys are ML-DSA-44 `QuorumCert`-purpose keys, one per **key epoch**
  `e = height / epoch_heights`; key `e` may sign heights `e · epoch_heights ..= (e + 1) ·
  epoch_heights − 1` and no others;
- they are derived at **`m/44'/931931'/1'/{c}'/{e}'`**, `c` the chain's index in the operator's
  configuration (ADR-0026, first amendment), and imported into the signer as seeds, each checked
  against the registered public key;
- a registration lists **1 to 256** vote keys (`MAX_VOTE_KEYS`). When they run out the
  validator can no longer vote: by design, rather than reuse a key past its budget. ADR-0026
  suggested devnet values of `epoch_heights = 10,000` and 64 keys; both are chain-spec
  parameters, not constants of the code;
- the signer refuses a key's 50,001st signature (§8), under the sign-leakage bound ADR-0014
  cites.

### 2.3 Registration and the chain spec

```text
ChainName             = len ‖ bytes                          ([a-z0-9-], 1..=64 bytes)
ValidatorRegistration = suite: (u32 role = Identity, u16 version)
                      ‖ identity: (scheme: u16 ‖ len ‖ bytes)
                      ‖ chain: ChainName ‖ epoch_heights: varint u64 (≥ 1)
                      ‖ transport: [u8; 32]                          (the validator's PeerId)
                      ‖ tx_suite: (u32 role = Transaction, u16 version)          (G7 · S1)
                      ‖ tx_key: (scheme: u16 ‖ len ‖ bytes)     (none of the vote keys; G7 · S1)
                      ‖ vote_suite: (u32 role = QuorumCert, u16 version)
                      ‖ vote_keys: len ‖ (scheme: u16 ‖ len ‖ bytes)…   (1..=256, none twice)
                      ‖ sig: (scheme: u16 ‖ len ‖ bytes)
                        └─ every field but `sig`, signed by the identity key under
                           huxplex-{network}:validator:registration:v1
ChainSpec             = network: u8 ‖ chain: ChainName ‖ epoch_heights: varint u64
                      ‖ validators: len ‖ ValidatorRegistration…  (1..=256, ascending by ValidatorId)
```

- A registration names its **chain** and **`epoch_heights`**, so the identity key signs exactly
  which key may sign which heights on which chain, and a registration cannot be moved into
  another chain's spec. Votes name no chain, so without this a `nil` vote (the all-zero
  `BlockId` on every chain) would replay onto another chain on the same network.
- A registration binds one **`Transaction` key** (G7 · S1; ADR-0027 §6): the validator's witness
  on a parameter change, which the ledger reads from the spec through its `Authority` (G7 · S5;
  [03 §3.4](03-hrm-state-transition.md)). It may not be one of its own vote keys. A quorum of
  signers there is `⌊2n/3⌋ + 1` of the set, the same quorum as a certificate's.
- A chain spec refuses a vote key that appears twice, in one registration or across two, any key
  (vote or `Transaction`) that two validators register, and a registration whose chain or
  `epoch_heights` differs from the spec's. The network is the
  spec's; a registration's signature is checked under that network's context.
- Structure is checked whenever a registration or spec is built or decoded (one function each);
  the SLH-DSA signature is checked by the validator set (`hux-consensus`), with a named refusal.
- **Committed at genesis.** Genesis creates one **chain-spec marker**: a resource with
  `logic_ref = H(builtin-logic, "chain-spec")`, `label = H(chain-spec, Codec(ChainSpec))`,
  quantity 0, no data, nonce 0. Its commitment is in the genesis `state_root`, so a node with
  another spec computes another genesis `BlockId` and cannot join. No transaction can create or
  consume it.

### 2.4 The leader

`leader(h, r) = validators[(h + r) mod n]`, computed as `((h mod n) + (r mod n)) mod n` (no
overflow), over the spec's `ValidatorId` order (D6). LB-VRF election and PQ-SSLE remain targets
(§13).

## 3. Messages

### 3.1 Votes and certificates (frozen at G2b)

```text
VotePhase         = code: u8   (1 PrePrepare, 2 Prepare, 3 Commit; 0 never)
Vote              = suite: (role = QuorumCert, version) ‖ height: u64 ‖ round: u32 ‖ phase
                  ‖ block_id: [u8; 32] ‖ voter: ValidatorId ‖ sig
                    sig: ML-DSA-44 over every preceding field, under the context of the vote's
                    OWN phase: huxplex-{network}:block:{preprepare|prepare|commit}:v1
QuorumCertificate = suite ‖ height ‖ round ‖ phase ‖ block_id
                  ‖ signers: len ‖ ValidatorId…   (strictly ascending)
                  ‖ sigs: len ‖ sig…              (same length; sigs[i] is signers[i]'s)
```

Tendermint's messages map one to one (D1):

| Algorithm 1 | Huxplex v1 |
|---|---|
| `⟨PROPOSAL, h, r, v, vr⟩` | a `PrePrepare` vote for `id(v)` signed by `leader(h, r)`, in a `ProposalEnvelope` (§3.2) with `v`'s header and, when `vr ≥ 0`, the **proof-of-lock**: a `Prepare` QC for `id(v)` at `vr` |
| `⟨PREVOTE, h, r, id(v) \| nil⟩` | a `Prepare` vote |
| `⟨PRECOMMIT, h, r, id(v) \| nil⟩` | a `Commit` vote |
| decision on `2f + 1` precommits | the `Commit` QC, kept by every node and carried as the next block's `qc` |

- **`nil` is the all-zero `BlockId`** (`BlockId::NIL`); a block whose id is zero is refused.
- The phase is inside the signed bytes **and** selects the context, so a vote relabelled to
  another phase cannot verify; the network is in the context, so a vote cannot cross networks.
- A QC has one encoding per set of votes (signers sorted). A QC is `quorum × 2,420 B` of
  signatures: no PQ aggregation is deployed (§13).
- A block carries in `qc` the `Commit` QC of its **parent**, block 1 included: at start-up
  each validator at genesis signs a `Commit` for the genesis `BlockId` at height 0, round 0, and
  a quorum of those is the **genesis certificate** (D26). Nothing else is ever signed at height
  0, so it cannot conflict.

### 3.2 Gossip and the block protocol (new at G6)

```text
ProposalEnvelope = pre_prepare: Vote ‖ valid_round: Option<u32>
                 ‖ proof: Option<QuorumCertificate> ‖ header: BlockHeader
ConsensusMessage = kind: u8 ‖ payload     1 = ProposalEnvelope, 2 = Vote, 3 = Evidence
Evidence         = kind: u8 ‖ payload     1 = DoubleSign, 2 = CausalRegression (G7)
  DoubleSign       = first: Vote ‖ second: Vote
                     (same voter, suite, height, round, phase; first.block_id < second.block_id)
  CausalRegression = pre_prepare: Vote ‖ header: BlockHeader ‖ parent: BlockHeader
                     (a PrePrepare signing header.id(), by header.proposer, at its height;
                      parent.id() = header.parent; header's stamp does not follow parent's, §6)
BlockRequest     = kind: u8 ‖ payload     1 = BlockId (GetBlock),
                                          2 = from: u64 ‖ max: u8 (GetCommitted, 1..=64)
BlockResponse    = kind: u8 ‖ payload     1 = Option<Block>,
                                          2 = [Block ‖ commit: QuorumCertificate] (≤ 64)
```

- Kind codes are explicit, never declaration order; `0` is never a kind.
- **Decoding checks shape**: an envelope's vote is a `PrePrepare` and not for `nil`; its header
  is the block the vote names (same id, same height); a valid round comes exactly with a proof;
  evidence's two votes share voter, suite, height, round and phase, differ in block, and are in
  `block_id` order (so one double-sign has one encoding, whoever saw it first); a batch asks for
  and holds 1 to 64 blocks. Whether a leader, a signature or a certificate is right is §4's.
- The envelope carries the block's **header**, not the block: a block may be 16 MiB of
  transactions and a gossip envelope is at most 4 MiB (D7). Bodies move by request (§9.2).
- Bounds: a consensus message ≤ 2 MiB (`MAX_CONSENSUS_MESSAGE_LEN`; a 256-signer proof-of-lock is
  about 630 KB); a block request ≤ 64 B; a block response ≤ `MAX_BLOCK_LEN + MAX_QC_LEN + 1 KiB`.

## 4. Verification

### 4.1 The pipeline, in order

Every consensus message a node receives passes `Pipeline::check` before the core sees it
(D10, D24; `pipeline.rs`). The steps run cheapest first, each refusing by its own name, and
G6-T4 tests them one by one:

| Step | Refusal | Penalty to the envelope's author |
|---|---|---|
| 1–2 · canonical, bounded decode; a `QuorumCert` suite (another role never decodes) | `Undecodable` | `Malformed` |
| · a message let through before (by content) | `Duplicate` | none |
| 3 · the voter is in the set | `NotMember` | `InvalidSignature` |
| 4 · the height is not below the window `current − 1 ..= current + 1` | `OutsideWindow` | none |
| 5 · the voter registered a key for `epoch(height)` | `NoKeyForEpoch` | `InvalidSignature` |
| · the vote's suite is the one it registered | `WrongSuite` | `InvalidSignature` |
| 6 · the signature verifies under that key, the vote's own phase and the node's network | `BadSignature` | `InvalidSignature` |
| 7 · an envelope: its `PrePrepare` is signed by `leader(h, r)`; a fresh block (`vr` absent) was built by its signer (`header.proposer`); a proof-of-lock is a valid `Prepare` QC (§4.2) for the same block at `vr < r` | `NotLeader`, `WrongProposer`, `Proposal` | `InvalidSignature` |
| 8 · the height is not above the window | `Ahead`, naming the signer | none; the signer counts towards a catch-up (§9.4) |

- A vote or proposal above the window passes every other check before it is refused, because a
  node acts on it: `Ahead` means its validator signed it (G7 D30). A height is its sender's word
  until then, so nothing is computed from it that could overflow.
- A `PrePrepare` travels only inside an envelope (`LoneProposal`).
- Evidence is checked by its signatures (§4.3), at any height up to `current + 1`
  (`Evidence`); above it, it is `OutsideWindow`, unverified, and starts nothing. Its duplicate
  slot is `(height, round, tag, offender)`, where a double-sign's tag is its phase and a causal
  regression's is `0x82`, so the two never shadow each other. The slot alone counts: a second
  piece for it is a `Duplicate` whichever two blocks it names, and stays one however far the
  height moves (G7 D32).
- At most **16** pieces of evidence (`EVIDENCE_CAP`) are taken against one validator; one more is
  refused as `EnoughEvidence`, before any signature work, and costs nobody anything, since its
  sender may hold less (G7 D32, §10).
- Penalties cost the gossip envelope's author, never a relay; duplicates and window misses
  cost nothing (D26).
- The duplicate memory forgets heights below `current − 1` and empties itself at 100,000
  entries (`SEEN_CAP`), which costs only re-verification.
- A message let through but **not kept** is forgotten (D38): a vote the keeper drops at a lower
  future round than its voter's highest (§5), and a message for the next height dropped by a full
  buffer. Remembered, no copy of it could arrive again, and a round that needs it would never
  complete: the soak held two honest validators at a round for good this way, the third a round
  ahead. Forgetting costs a replayed message one verification, as any new message costs.
- So is a message **kept and then let go** (D41): a voter's messages at a future round, replaced
  when its higher future round arrives (§5.4). The core reports them (`Output::Dropped`) and the
  node forgets them. Such a message can come again: its voter's re-broadcast while the voter is
  still in that round, and a precommit for a block at every re-broadcast for the rest of the
  height (§9.3). Remembered, it would be refused for good once the node reaches that round,
  where it may be the vote the round needs.
- A **conflicting** vote (same voter and slot, another block) is not a duplicate: it is verified
  and passed on, so the core reports the pair as evidence and counts the first conflict (§5.4).

### 4.2 Certificates

`verify_qc` accepts a QC for an expected phase when: its suite is a supported `QuorumCert`
suite; its signers are members, strictly ascending; there are at least `quorum` of them; and
each signature verifies under that signer's key for `epoch(height)`, the QC's phase context and
the node's network, over `(suite, height, round, phase, block_id, signer)`. A QC for `nil` is
never a block's certificate.

### 4.3 Evidence

`verify_evidence` checks each signature as §4.1 steps 3, 5 and 6 would. Valid double-sign
evidence proves the voter signed two blocks at one `(height, round, phase)`: both votes are
checked, under the same key.

Valid causal-regression evidence (G7) proves the proposer signed a block whose causal stamp
does not follow its parent's (§6). Its shape is checked when it is built or decoded: the vote
is a `PrePrepare` (`NotPrePrepare`), for `header.id()` at `header.height`
(`HeaderNotProposed`), by `header.proposer` (`ProposerMismatch`: a re-proposal convicts the
block's own proposer, not the leader re-proposing it); `parent.id()` is `header.parent`, one
height below (`WrongParent`); and the stamp truly does not follow (`StampFollows`). Then only the one
signature is checked. No certificate for the parent is needed: the signed header names its
parent by hash, so no other parent can be substituted without a second preimage, and whether
the parent was committed does not change the offence (ADR-0027's amendment of 2026-12-29).

## 5. The core: Algorithm 1

`hux-consensus/src/machine.rs`, with `keeper.rs` (the vote tally). The core is a pure function
of its inputs: no clock, no I/O, no randomness (D2, D22).

### 5.1 Boundary

| In | Out |
|---|---|
| a verified proposal; a verified vote; `Timeout(height, round, step)`; `Verdict(block_id, valid)`; `Value(block)` | `Sign(vote)`; `Validate(block_id)`; `GetValue`; `Schedule(timeout)`; `Decide(decision)`; `Evidence` |

Verified inputs are types only verification constructs. A signed vote counts only when it comes
back as an input, as anyone's would.

### 5.2 A height

- **One core per height.** `Core::new(set, me, height, signed)` starts or resumes a height;
  after `Decide` it takes no input, and the node starts the next height with a new core (line
  53's reset, by construction). An input for another height is ignored with a named reason.
- **Validity before voting (line 22, 28).** A validator prevotes a block only if the ledger
  accepts it: its proposer is a member, its parent certificate passes `verify_qc` as a `Commit`
  QC for the tip, and `check_block` accepts it on the parent state (D1, D26). Every committed
  block is therefore already executed, and its `state_root` is the agreed post-state.
- **Locks (lines 22–29, 36).** The lock is the highest-round non-`nil` `Commit` vote this
  validator signed at the height.
- **The valid value (lines 42–43).** The newest block a quorum prevoted in the validator's current
  round, with that `Prepare` QC. Both MUST be durable **before** the `Commit` vote that locks the
  block is signed (G7 D29): a lock whose proof is lost can hold the height for good (§5.3).
- **A round is validated once it is reached** (G7 D32). The core keeps a proposal above its
  current round (§5.4) but asks the ledger about it (`Validate`) only when it gets there. One
  validator leads a round in every `n`, without end, and can propose in all of them at once; a
  body fetched, executed and kept for each would cost every node without bound. No decision waits
  on it: a quorum at a higher round moves the core there first (line 55).
- **Re-proposal (line 15).** A leader with a `validValue` re-proposes it with its round as `vr`
  and the `Prepare` QC for it as proof; otherwise it asks the node for a value (`GetValue`). A
  re-proposed block keeps its header, so its `proposer` may be an earlier round's leader.
- **Decision (line 49).** A proposal and a quorum of `Commit` votes for it, at any round:
  `Decide(height, block, commit QC)`.
- **Round skip (line 55).** On `f + 1` validators seen in higher rounds, the core goes to the
  `(f + 1)`-th highest of their rounds: at least one honest validator has reached it.
- **One deviation, for liveness:** the proposer schedules `timeoutPropose` too (as CometBFT
  does; line 18 schedules it only for the others), so a proposer whose node never returns a
  value prevotes `nil` rather than wait for a round skip.

### 5.3 Restart

At a restart the core is given what the signer holds at the height (`signed_at`): the lock is
recomputed from it, and round and step resume from the newest vote (ADR-0026 §4). A restart
cannot forget a lock the signer remembers.

It is also given the valid value's `Prepare` QC from the consensus store, and verifies it again.
Without it a restarted validator would refuse every block but the one it is locked on, and could
not re-propose that one with the proof that lets the others accept it. With `f` validators silent
and one locked, or with two of four locked, no block could then gather a quorum, in any round
(G7 D29). A kept round that is not below the round the core resumes in is not re-proposed there:
`vr < r` is the envelope's rule.

A proposer that signed a proposal before a crash finds its block and envelope in the consensus
store and re-broadcasts the **same** envelope (§9.5; G6-T3).

### 5.4 Retention, conflicts and evidence

- At rounds up to the current one, every voter's first vote per `(round, phase)` is kept, and
  its **first conflicting** vote too, counted for the block it names (D30). A leader's second
  proposal at a round is kept for line 49. Safe by quorum intersection, and bounded: at most two
  messages per voter and slot. Without it, a two-faced validator could give one honest node a
  decision the others could never see.
- Above the current round, only each voter's highest round is kept, so a Byzantine validator
  cannot fill memory with future rounds. A vote dropped by this bound, and the messages of a
  voter's lower future round replaced by its higher one, are forgotten by the pipeline, so the
  voter's re-broadcast is counted once the round is reached (D38, D41, §4.1).
- A voter's two different votes at one slot are reported once as `Evidence::DoubleSign`, and one
  voter at most `EVIDENCE_CAP` times in a height (G7 D32).
- What the node remembers of a proposal beside the core (its `PrePrepare`, its header, whom to ask
  for the body) is kept only while the core keeps the proposal (G7 D32).

## 6. Timing

Timeouts are node configuration, local timers, never consensus data (D8, D9):

| Timeout | Formula | Devnet (`Timeouts::DEVNET`) |
|---|---|---|
| propose | `propose + propose_delta × round` | 1 s + 0.5 s × round |
| prevote, precommit | `vote + vote_delta × round` | 0.5 s + 0.25 s × round |
| `timeout_commit` (after a decision, before the next height) | fixed | 1 s |
| re-broadcast (§9.3) | fixed | 2 s |
| catch-up retry (§9.4) | fixed | 1 s |
| one catch-up request (§9.4, D36) | fixed | 10 s |
| one body fetch (§9.2, D39) | fixed | 10 s |
| asking an absent signer again (§8.1, G7 · S7 D18; `SIGNER_RETRY`) | fixed | 250 ms |

- **Empty blocks are produced** (D14): after `timeout_commit` the leader proposes whatever the
  mempool holds, possibly nothing.
- **Time is advisory** (D8). `header.timestamp` and the causal stamp are checked only as the
  ledger checks them, for non-regression against the parent. There is **no upper bound against
  a local clock**: nothing in v1 consumes block time (no time locks in v1, owner's decision). A
  proposer stamps `max(parent's, wall clock)` and advances shard 0's causal counter.
- **The causal stamp follows its parent exactly** (G7 · S2; ADR-0027 §5). A block's `vclock`
  holds one entry, shard 0's, equal to the parent's counter plus one (a parent without one
  counts as 0), and its HLC is not below the parent's. One function holds the rule,
  `CausalStamp::check_successor`, which the ledger (`InvalidBlock::CausalRegression`), the
  evidence (§4.3) and the proposer share. It refuses, by name, a counter at `u64::MAX`
  (`Exhausted`), another shard's entry (`ForeignShard`), a counter that is not the next one,
  missing included (`NotNext`), and an HLC that falls (`HlcRegression`).

## 7. Safety and liveness

- **Safety.** Algorithm 1's argument: two `Commit` QCs for different blocks at one height would
  need a validator in both quorums (they intersect in at least `f + 1`), so an honest validator
  that signed against its lock or twice at one slot. The signer makes the second impossible
  (§8), and the lock derived from the signer's log makes the first impossible across restarts.
- **Liveness.** After GST, round synchronisation (line 55) brings honest validators to a common
  round within a propose timeout, a re-broadcast interval and a message delay; a round decides
  under an honest leader whose valid round is the highest among honest validators, and
  round-robin reaches one within `n` rounds.
- **How it is checked** (none of this is a proof; §13):
  - a **deterministic simulator** (`hux-consensus/tests/sim/`, D15, D23): real cores, real
    ML-DSA keys, virtual time, partitions, nine named Byzantine strategies; agreement, validity,
    no honest double sign, no honest vote for a refused block, liveness and round
    synchronisation after GST checked after **every** event, over seeded runs;
  - a **fuzz target**, `consensus_sim` (D32): the same simulator with every choice taken from
    the fuzzer's input;
  - **live adversaries** on real QUIC (G6-T1 to G6-T4, D16, D27) and the **soak** (D18, D32):
    four validators, an adversary rotating its strategy each minute, partitions and a
    crash-restart each minute;
  - a **replay pin** (D20): 64 heights over real ledgers, identical on the three architectures;
  - **one test per line** of Algorithm 1 that the core implements (S3), each citing its line.
- **Not yet done:** reading Malachite's Quint specification and the Tendermint TLA+
  specification against the core, rule by rule, as the plan's risk table intends. The core
  follows the paper's Algorithm 1 and cites its lines; the two specifications were references
  for its design (D2), not checked against the code.

## 8. The signer

`hux-signer` is the only holder of vote keys (D4, D21). Consensus code asks it to sign; it never
holds a key. A request is answered in this order, each refusal named:

1. a slot `(height, round, phase)` already signed returns the **stored** vote if the block is
   the same (a restarted node re-broadcasts without a second signature), and is refused as
   conflicting if not;
2. a slot at or below the high-water mark is refused (ADR-0014 rule 3);
3. the slot's epoch must be registered, not retired, and imported;
4. its key must have signed fewer than **50,000** times (`SIGNATURE_CAP`).

Only then is the vote signed, and the signature leaves the signer only after the transaction
recording it (the vote, the count, and the deletion of older epochs' seeds) has **committed**:
write-ahead, so a crash at any instant leaves it unable to sign a conflicting vote. A key is
**retired** once the signer has signed in a later epoch, and its seed deleted; importing a
retired key is refused.

**Store:** its own redb file, format `huxplex-signer/1`, each write one transaction with
immediate durability. Tables: `votes` by slot (the last two heights signed; the newest is the
high-water mark), `counts` per epoch, `keys` (seeds of imported, unretired epochs), `meta`
(format, network, registration). A store is bound to one registration and network. G6-T3 kills
a signer process with SIGKILL at random points of a seeded stream of requests, and checks that no
slot was ever answered with two votes, every acknowledged vote survived, and the counts are exact.

### 8.1 The signer as a process (G7 · S7, plan D18)

The node holds no vote key: the signer runs as `hux-signer run`, a process of its own, and the
node reaches it through a client implementing the same trait (`sign`, `signed_at`). Seeds enter
the log offline, by `hux-signer import`; `run` reads no key file.

**Access.** The socket is `signer.sock` in a directory the signer creates with mode 0700, or
refuses if any other user may enter it; the socket itself is 0600 and owned by the directory's
owner. One connection is served at a time; a second is answered `Busy` and closed.

**Frames.** Each message is a 4-byte big-endian length, then that many bytes of the canonical
encoding. The length is checked before anything is allocated: at most 1 KiB for a request and
16 MiB for an answer.

**Conversation.** The client sends `Hello { version, network, voter }` first. The signer answers
`Hello { voter }`, or `Mismatch` with the reason (protocol version 1, the network code, the
validator) and closes. Then:

- `Sign { height, round, phase, block_id }` is answered with a `Vote` or an error;
- `SignedAt { height }` is answered with `Votes`.

Each is answered by the guard exactly as in the node's process (§8): order, refusals and
write-ahead. Errors name the refusal, an unregistered or retired epoch, a crypto failure, an answer
too long for a frame, or a failure. Any malformed frame, or a second `Hello`, ends the connection
and never the signer. A failure of the signer's own log ends the signer.

**The client** waits at most 2 s for an answer. It refuses any vote that does not name its own
validator, the slot asked and the block asked. Losing the connection, `Busy`, a timeout or a
remote failure is `Unavailable`. A signer for another validator is `WrongStore`, and stops the
engine.

**The engine and an absent signer.** `Unavailable` delays the request, never the node:

- a vote or proposal is asked for again every 250 ms while the core is at its height and round,
  and dropped once the core has moved on. It is never skipped for good: the core has gone on as
  if it were sent, and in Algorithm 1 no prevote or precommit timeout starts before a quorum of
  votes is seen (§5), so a quorum that needs it would wait forever;
- a height start is deferred, with the core cleared, and retried every 250 ms, since a core
  started without the signer's memory of its height could vote against its own lock (§5.3);
- a re-broadcast sends nothing until the next interval.

Each unanswered request is counted in `Status.signer_unreachable`. The client reconnects on its
next request. Asking again is safe: the guard judges each request as it would the first, and an
identical request is answered with the stored vote.

## 9. The node

### 9.1 Gossip

One topic, **`huxplex/consensus`**, network-wide, carries proposals, votes and evidence, each in
the transport's signed `GossipMessage` under `huxplex-{network}:gossip:huxplex/consensus:v1`
(D24). A gossiped vote therefore carries two ML-DSA signatures: the vote's and the envelope's
(measured by G6-T5).

**What is forwarded (D40).** The consensus topic is judged ([05 §5](05-network-wire-protocol.md)):
a validator forwards a consensus message only once its engine has judged it. A message the
pipeline lets through is forwarded. A copy of one it has seen is forwarded only when the
envelope carrying it is signed by the registered transport key of the validator that signed the
vote or proposal inside, which is that validator re-broadcasting it (§9.3) for peers that missed
it; a copy anyone else re-sends is withheld. A copy of evidence is never forwarded again: it
names two signers and is anyone's to relay. Anything the pipeline refuses is withheld, at no
peer's cost beyond the penalty its author already bears. Forwarding every valid envelope let one
peer re-send old messages under its own signatures and have every honest validator relay them to
every other: in the soak, with an adversary re-sending all it heard, honest validators' own votes
waited behind that traffic in GossipSub's per-peer queue until GossipSub dropped them (a publish
waits at most 5 s), with every connection up, and a round that needed every honest vote never
completed.

### 9.2 Block bodies

A body is fetched by `GetBlock` on `/huxplex/{network}/block/1.0.0` (libp2p request-response)
from **every source at once** (D39): the peers that relayed its envelope, the proposer's
registered transport peer, and the registered transport peers of validators whose prevote or
precommit named the block, since a validator votes for a block only once it has judged it. Each
request waits at most `fetch_request` (devnet 10 s), not the protocol's 30 s, and the first body
whose id and `tx_root` are the header's is taken; the requests still running are dropped. A body
that is not the header's costs its sender `BadBlockResponse`, and the fetch waits for the other
sources; "none" and silence cost nothing. A node runs one fetch per block at a time, asked again
at the next re-broadcast once the last ended or outlived `fetch_request`. Fetched bodies are not
persisted: they can be fetched again (D26).

**A bad copy is not a bad block** (G7 D31). A `BlockId` covers the header, the transactions' bodies
and the state, but not the parent's certificate or any witness, so a peer can damage either under
a good id. A validator MUST NOT take such a fault for the block's. It refuses a block only for
what is wrong in every copy: the header, a transaction's body, its outputs, the evidence and the
signers a body names, or the state
(`InvalidBlock::holds_for_every_copy`, [03 §4](03-hrm-state-transition.md)). Anything reached by
reading the certificate, a witness, a length that counts witnesses, or a program's answer (programs
read witnesses) gives **no verdict**: the copy is dropped and never handed on, its sender is
penalised `BadBlockResponse` and not asked for this block again, and the other sources are asked
at once. An honest node hands over only copies it has judged, so it never pays this. If no good
copy comes, the round ends as with no body, in a `nil` prevote on timeout.

Before D31 such a copy earned the block a refusal for good. A leader could hand one validator a
damaged copy and two others a good one, vote with them until they locked, and fall silent: the
locked two accept no other block, the third never accepted theirs, and the chain halted with one
faulty validator of four.

Asking one source after another, each for 30 s, let a source that was cut off or had restarted
hold a body back for many rounds while another source held it: a body judged after the propose
timeout earns a `nil` prevote, and the soak's stall was the round lost each time, in its cycle
where an adversary that never votes makes every honest vote necessary.

### 9.3 Re-broadcast

Every re-broadcast interval a validator re-publishes its own messages of its current round (its
votes and its proposal), its own `Commit` votes for a block, not `nil`, of earlier rounds at the
height, and its `Commit` votes at the height below, the genesis vote included, and asks again
for bodies still missing (D26). This makes the paper's gossip assumption true, for every message
liveness needs, on a network whose GossipSub does not redeliver.

*Amended at G7 · S11 ([G7 plan](../18-implementation-plan/09-g7-devnet.md) D22), by the owner's
decision of 2026-12-30, refined as built:* until then every round of the height was resent, and
each failed round added its `nil` votes and a proposal to every later burst, so an overload fed
itself (D42). A peer behind by rounds needs only the current one: it skips there on `f + 1`
messages (§5), and a lock from an earlier round travels inside the proposal that names it, as
its proof. Only a precommit for a block matters after its round, since a decision is a quorum of
precommits at any round (Algorithm 1, line 49): validators that precommitted one block in a
round, each missing the others' precommits before moving on, would otherwise never learn that
the round decided, and with one of them gone ahead and `f` silent, no later round could reach a
quorum. With no core (between a commit and the next height's start, or while the signer does
not answer) nothing at the height is resent. Messages for the next height are buffered (at most 4,096,
`MAX_BUFFERED`) and replayed into the next core.

### 9.4 Catch-up

A node behind syncs (D11): on verified messages from `f + 1` validators at higher heights, the
next one or any above the window, it runs `GetCommitted(from, max ≤ 64)` with the peer that
delivered the last of them. One of the `f + 1` is honest, so the node's height is decided. Nothing
less may start a catch-up, because the node votes on nothing until it ends: until G7 D30 one
message above the window did, its signature unchecked, so any peer could hold a validator out of
consensus by repeating it. Each batch is checked by `check_batch` (`hux-consensus/src/sync.rs`: at most the number
asked; consecutive heights from the tip, each block following the one before it; each block's
`Commit` QC verified and for that block; each block's parent certificate present, verified and
for its parent) and applied through the ledger; a wrong answer costs the peer `BadBlockResponse`. While
`f + 1` validators are still known to be ahead and nothing runs, it asks again every catch-up
interval, each time the next of the peers that delivered their messages and then their
registered transport peers, never its own (D29): a Byzantine or unreachable peer costs a turn,
never liveness. A turn is bounded: each request waits at most `catch_up_request` (devnet 10 s),
not the block protocol's 30 s, and a request that times out costs the peer nothing (D36). A
node behind votes on nothing while it syncs, so this bound is what one silent peer can hold it
for.

A node can also be behind with no one ahead to see (D37). It holds a quorum of `Commit` votes
for a block at its own height, so the block is decided, but it missed the proposal, and the core
decides only on a proposal (Algorithm 1, line 49). The others have moved on and wait at the next
height in silence until their propose timeout fires, which, when the node behind is the next
leader, is the whole timeout. So a quorum of `Commit` votes for one block, held a re-broadcast
and a catch-up interval without a decision, also starts a catch-up, from the voters' registered
transport peers. The wait lets a proposer that is still up re-send its proposal first; asking the
voters, not whoever relayed their votes, keeps a relay that never answers out of the turn. Since
a catch-up stops the node, the next one, by either rule, waits a catch-up interval from the end
of the last, not its start: the node then always runs a whole interval between two. A quorum is
`2f + 1` signatures, so a Byzantine
minority cannot fake one, and the catch-up applies only blocks with a valid certificate: this
changes when a node syncs, never what it accepts. It is CometBFT's rule of fetching a block it
sees `+2/3` precommits for, done with the catch-up the node already has.

### 9.5 Persistence and restart

Three stores (D13, D26):

- the **ledger's** (blocks and state, G3);
- the **consensus store**, its own redb file, format `huxplex-consensus/1`, bound to a network
  and a chain-spec id: `tip` (the last decision and its `Commit` QC), `blocks` and `proposals`
  (this validator's own blocks and envelopes, by height and round), `evidence` (by the
  offender's slot), `invalid_proposals` (by the leader's slot, D34), `meta`;
- the **signer's** (§8).

Write order: a decision is written to `tip` **before** the ledger applies its block, and at
start-up a `tip` one height above the ledger's is applied first; an own proposal's block is
stored **before** the signer signs its `PrePrepare`, and the envelope after. A crash at any
instant leaves nothing to redo, or one block to re-apply.

Stopping or crashing a validator stops its network node with it, whatever tasks it spawned
still hold a handle (`NodeHandle::shutdown`, awaited by `Validator::abort` and
`Validator::stop`; D33). Otherwise a node restarted on its key would share its identity with
its own old swarm.

A validator that crashes and restarts while its peers still hold its dead QUIC connection is
heard again: a connection established more than 5 s after the oldest open one to the same peer
replaces it, and a younger connection surviving the oldest is closed too, so the next connection
carries GossipSub's subscriptions (D28). A new connection that the per-peer limit refuses, while
the two connections held are older than 5 s, does the same (D35;
[05-network-wire-protocol](05-network-wire-protocol.md) §3.1).

### 9.6 The mempool

Linear, in `hux-node` (D12, D25). Transactions arrive on `shard/0/mempool`, are checked with the
STF's `validate` against the tip, under the chain's authority and the parameters in force there
(G7 · S5), deduplicated by `TxId` and capped (devnet: 8,192 transactions or 64 MiB; the newest is
refused, nothing evicted to make room), kept first-in first-out, and re-checked after every
commit. The proposer builds with `Ledger::propose` from `Mempool::select`, and proposes an empty
block if the ledger refuses the selection.

*Amended at G7 · S6 ([G7 plan](../18-implementation-plan/09-g7-devnet.md) D17), by the owner's
decisions of 2026-12-29:*

- **The fee is a floor, not a priority.** A transaction must pay at least its fee to be admitted
  (the STF's check 9); the pool does not order by fee. Every fee is burned and v1 pays proposers
  nothing, so fee order would profit no one and would bring replacement and eviction rules.
- **Slashes and parameter changes are held outside the caps and offered first.** Neither owes a
  fee, and neither may be crowded out by a pool kept full of payments, or a slash or a quorum's
  change could be held off for as long as the flood lasted. Such a transaction (`LogicProof`
  kind 4 or 5, `stf::is_fee_exempt`) is not refused as `Full` and takes no payment's room, and
  `Mempool::select` takes the pooled ones, in arrival order, before any other. Every other check
  applies to it: it is admitted only if its evidence convicts or its quorum is met, and its
  nullifier is claimed, so at most one slash per validator and one change are pooled: *n* + 1
  transactions over the caps, for a set of *n*.

*Amended at G7 · S11 ([G7 plan](../18-implementation-plan/09-g7-devnet.md) D23), by the owner's
decision of 2026-12-30:* **the mempool topic is judged** as the consensus topic is (§9.1, D40).
A validator forwards a transaction only when its pool admits it, and withholds every refusal. Its
envelope's author is penalised only for what is always the author's fault: bytes that are no
canonical, bounded transaction, and a signature the transaction carries that does not verify (a
witness, a slash's evidence, a parameter change's quorum), which every honest node judges alike
whatever its tip. A copy already pooled, a full pool, a conflict with a pooled transaction and a
transaction invalid against the tip cost no one: an honest author on another tip, or an honest
relay, can send any of them.

### 9.7 Metrics

The node meters what post-quantum signatures cost (D17, D31; G6-T5): per committed height,
ML-DSA signature and public-key bytes against all bytes, in the block and in the consensus
traffic received and published, and verification time with a count at four sites (`envelope`,
`vote`, `certificate`, `witness`) against the height's wall time; the last 1,024 heights and
totals, rendered as OpenMetrics text (`Validator::metrics`).

## 10. Misbehaviour and slashing (NORMATIVE; corrected at G6)

| Condition | Evidence | v1 status |
|---|---|---|
| **Double-sign** | two valid votes by one validator for the same `(height, round, phase)` with different `block_id`s, `nil` included | ✅ `Evidence::DoubleSign`: detected by the core, verified with the set alone (§4.3), gossiped, persisted in the consensus store, exported (`Validator::evidence`). On a bonded chain, **slashed** (G7 · S4, below) |
| **Causal regression** (G7) | a signed `PrePrepare` for a header whose causal stamp does not follow its parent's (§6) | ✅ `Evidence::CausalRegression` (G7 · S2): the `PrePrepare`, the header and the parent header, checked from the two headers and the set alone (§4.3), with no parent state and no certificate. A node builds it when the ledger refuses a proposal it received for its stamp (G7 · S4): from the leader's `PrePrepare`, the header and its own tip's header. Then kept, gossiped and **slashed** as a double-sign is |
| **Invalid proposal** | a signed `PrePrepare` for a block the ledger refuses (a causal regression is also evidence, above, since G7 · S4) | ✅ **detected and recorded locally** (D34): honest validators prevote `nil`, so the block is never committed (a fault that may be only the copy's gives no verdict and no record: the leader signed nothing wrong, §9.2, G7 D31), and each keeps the leader's signed `PrePrepare`, the block's header and the reason, the first per leader's slot `(height, round)`, in the consensus store, exported by `Validator::invalid_proposals`. The header, not the body: a body may be 16 MiB, and the header names it by id and `tx_root`. Not gossiped and never slashed: checking it needs the parent state |
| ~~Conflicting commit~~ | ~~`Commit` votes for two blocks at one height~~ | **Withdrawn** (ADR-0026 §5): an honest validator may precommit different blocks in different rounds after a newer proof-of-lock releases its lock. Its intent, *amnesia*, needs justification-carrying evidence: research |

The signer's guard (§8) prevents double-signing before the fact; evidence is the record after
it, and from G7 the penalty.

**How much evidence is kept** (G7 D32). A faulty validator can sign two blocks at every round of
every height there has been, and each pair is valid evidence against it. So a node keeps, gossips
and forwards at most `EVIDENCE_CAP` = 16 pieces against any one validator, over the life of its
consensus store, received and found together. One piece burns the whole bond, so more would change
nothing; the rest are a record of what else it did, and a spare if a slash is lost. Nodes may hold
different sixteen: each convicts alike, and every slash of one bond claims the same nullifier. The
cap is node policy, not a rule about blocks: a slash is valid whatever a node holds. It is to be
revisited if a validator can ever bond again.

**The slash** (G7 · S4; [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md) §3). A
chain may bond each validator at genesis: one bond of HUX under the stake logic
([03 §3.3, §5](03-hrm-state-transition.md)). Evidence reaches a block in a transaction, whose
proof is the evidence (`LogicProof` kind 4, [01 §3.2](01-data-model-and-encoding.md)), so no
frozen layout changed. The ledger verifies it through an `Authority` built from the chain's
validator set (`hux-node`'s `SetAuthority`), so a slash is valid exactly when this section's
verification (§4.3) holds. Each node, on evidence it keeps for the first time (its own or
received), builds the slash of the offender's bond while that bond is live, admits it to its
mempool and publishes it, before the evidence itself; evidence kept before a restart is
re-slashed on opening. The slash is then a transaction like any: gossiped, included by the next
honest leader, committed once. The whole bond is burned; votes are not stake-weighted in v1 and
the set does not change, so a slashed validator still votes: the penalty is its stake, not its
seat (ADR-0027 §3).

**One chain per vote key: an operator's rule, and now a costly one.** Votes name no chain (§2.1):
a registration's binding of its vote keys to one chain is what keeps a vote from replaying. A
validator that registers the *same* vote keys on two chains of one network (one master seed and
one chain index, `vote_seed(master, c, epoch)`, used twice) signs votes that verify on both, so
its honest vote on one, at a slot where it voted for another block on the other, is a valid
double-sign here. Since G7 · S4 that evidence burns its bond. Each chain MUST take its own chain
index (`c`); a protocol fix (a chain-bound vote context) would change the frozen vote layout and
is the owner's decision, raised at G7 · S4.

## 11. Determinism

Every consensus check is a deterministic function of signed messages, the chain spec and the
ledger's state. No wall-clock value is consensus data; timeouts are local. The D20 replay pins
(64 simulated heights; 64 heights over real ledgers, by each block's id and state root) are the
same constants on `x86_64`, `aarch64` Linux and `arm64` macOS.

## 12. Parameters

| Name | Value | Where |
|---|---|---|
| quorum | `⌊2n/3⌋ + 1` validators | `set.rs` |
| validators | 1..=256 | `MAX_VALIDATORS` |
| vote keys per registration | 1..=256 | `MAX_VOTE_KEYS` |
| `epoch_heights` | ≥ 1, per chain spec | `ChainSpec` |
| signatures per vote key | ≤ 50,000 | `SIGNATURE_CAP` |
| pipeline window | `current − 1 ..= current + 1` | `pipeline.rs` |
| duplicate memory | 100,000 messages | `SEEN_CAP` |
| buffered next-height messages | 4,096 | `MAX_BUFFERED` |
| committed blocks per catch-up request | 1..=64 | `MAX_COMMITTED_BATCH` |
| consensus message | ≤ 2 MiB | `MAX_CONSENSUS_MESSAGE_LEN` |
| block request timeout | 30 s; a catch-up request waits at most `Timeouts::catch_up_request` (D36), a body fetch `Timeouts::fetch_request` (D39) | `block::REQUEST_TIMEOUT` |
| devnet timeouts | §6 | `Timeouts::DEVNET` |
| devnet mempool | 8,192 transactions or 64 MiB; slashes and parameter changes outside the caps, at most *n* + 1 (§9.6) | `Caps::DEVNET` |

## 13. What v1 does not build

- **Stake-weighted votes, rewards, unbonding and ejection.** A bond is burned by evidence (§10),
  and that is all stake does in v1: votes count one per validator, nothing is paid, nothing
  unbonds (that would need a time lock), and a slashed validator keeps its seat until a new
  chain spec.
- **Amnesia evidence**, which needs justification-carrying messages: research.
- **A dynamic validator set**: v1's set changes only with a new chain spec.
- **Signature aggregation** for QCs: a QC is `quorum` separate ML-DSA signatures (R-A1).
- **The DAG mempool and a 2-chain commit rule** (ADR-0004): a later consensus version, with its
  own ADR.
- **LB-VRF leader election and PQ-SSLE**: round-robin in v1.
- **Signer access beyond one user**: the socket admits any process of the owning user while
  the node is not connected (§8.1, D18), which could push the high-water mark ahead and keep the
  validator from voting, never make it sign twice. Credentials checked on the socket, or a signer
  on another machine, come after v1.
- **Erasure-coded block propagation** (ADR-0020, reserved): bodies move by request.
- **A written proof or model check** of the transcription: §7's tests are evidence, not proof;
  the formal treatment is tracked in [11-research](../11-research/).

### Open questions

- Is `quorum × 2,420 B` per certificate tolerable at the validator counts v1 aims for? G6-T5
  measures it (signatures were about 96 % of an empty block's bytes, 4 validators); G7 at
  scale.
- What aggregation or threshold construction replaces separate signatures, and when?
- When does leader election move off round-robin, and to what?
- Does the core match Malachite's Quint specification and the Tendermint TLA+ specification rule
  for rule? Not yet read against the code (§7).
