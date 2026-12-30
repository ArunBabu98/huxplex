# 09 — G7 · Devnet, the v1 exit gate (the economy, separate processes, the 24-hour soak, the report)

> **Entry:** G6 (closed 2026-12-29). Its PR #34 is not merged, so this branch is stacked on it,
> and through it on G4's #31. **Unblocks:** G8 and G9, everything in the action plan's Part II.
> This gate **is** the [v1 scope contract](../15-specifications/06-v1-scope.md): its §2 checked,
> each box backed by tests in CI, the §4 exit criteria met, and G7-T5 enforced in CI from then on
> ([action plan §G7](../16-action-plan.md#g7--devnet---the-v1-exit-gate)).
>
> The foundations are **[ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)**,
> **accepted** by the owner 2026-12-29, as proposed. Its four framing choices are the owner's,
> made the same day:
> - one G7, with the economy built first;
> - validators vote on parameters;
> - the devnet is processes on one machine;
> - the causal stamp is tightened in v1.
>
> The mechanisms it decides:
> - HUX burned as fees;
> - stake bonded at genesis and burned by evidence;
> - parameters changed by a quorum transaction;
> - the signer in a process of its own.
>
> This file is the *how*: which file, in what order, proven by which test.
>
> **Status: 🟡 in progress.** Plan written and ADR-0027 accepted 2026-12-29. S1 (keys), S2
> (the stamp), S3 (HUX, fees, burn), S4 (authority, bonds, slashes) and S5 (parameters) done the
> same day; S2 amended ADR-0027 §3 and D4 (the causal-regression evidence carries no
> certificate); S4 refined D3, D4 and D8 as built (one bond per validator; the authority need not
> name bonds); S5 amended ADR-0027 §3, §4 and D6 by the owner's two decisions (slashes and
> parameter changes owe no fee; a change must be safe). S6 (the node and the economy) done the same
> day, with D17, the owner's two decisions on the mempool: the fee is a floor, not a priority;
> slashes and parameter changes are held outside the caps and proposed first. S7 (the signer as a
> process) done 2026-12-30, with D18, the owner's three decisions on reaching the signer.

## Why this gate is load-bearing

Every earlier gate built a part. This one makes them a chain that others could run, and proves it
for a day. Its failures are of three kinds:
- **A devnet that runs only in one test process** proves less than it seems. Process
  boundaries, real configuration, restarts from disk and a node joining from nothing are where
  integration bugs live (G7-T2, G7-T3).
- **An economy bolted on after the soak** is unsoaked. Fees, slashing and parameter changes enter
  the consensus path, and a bug there is a fork. So they come first, and the 24 hours run on them
  (G7-T1).
- **v1's deliverable is data.** If the metrics cannot be served, gathered and written up, v1
  produced nothing (G7-T4).

G7-T5 keeps the agent economy off the critical path for good, as a CI check rather than a
promise.

## What G7 must deliver

v1 scope §2, the 8 boxes still open after G6, and §4's exit criteria:

| What | Where in this plan |
|---|---|
| Signer guard + slashing for double-sign and causal regression (half-met at G6) | D3–D5, S2, S4; G7-E2, G7-E3 |
| 3–5 nodes produce and finalize blocks on a local devnet (half-met: in-process at G6) | D9, D14, S8, S13; G7-T1 |
| Basic staking with HUX; slashing wired | D3, D4, S4; G7-E2 |
| Burn-based fee accounting | D1, D2, S3; G7-E1 |
| Soulbound merit (SNTNC) *MAY* exist, off the critical path | **Not built**: it is permitted, not required, and building it would only add surface. G7-T5 keeps any future one off the critical path |
| Validator key custody per ADR-0014 (half-met at G6) | D7, S1, S7 |
| Metrics export: PQ overhead, block time, parallel speedup, state growth | D11, S9; G7-T4 |
| Basic governance parameter voting | D6, S5; G7-E4 |
| §4.1 a 3–5 node devnet for ≥ 24 h without a safety fault | S13; G7-T1 |
| §4.2 every §2 box backed by tests in CI | S12 |
| §4.3 a research report from the exported metrics | D12, S14; G7-T4 |
| §4.4 a security self-review of the consensus and crypto path | D16, S14 |

## The shape to build

```
crates/hux-types/src/consensus/validator.rs   # the registration binds a Transaction key (D7)      (S1)
crates/hux-crypto/src/bip32.rs                # SLH-DSA seeds: the identity key's HD path (D7)      (S1)
crates/hux-signer/src/keygen.rs               # a validator's identity and Transaction keys (D7)    (S1)
crates/hux-types/src/consensus/evidence.rs    # Evidence::CausalRegression (D4)                     (S2)
crates/hux-state/src/ledger.rs                # the tightened stamp (D5); check 9 with the burn (D2) (S2, S3)
crates/hux-state/src/fee.rs                   # NEW — weight scalar, fee, burn (D2)                 (S3)
crates/hux-types/src/consensus/transaction.rs # LogicProof kinds 4 Evidence, 5 Quorum (D4, D6)      (S4, S5)
crates/hux-state/src/authority.rs             # NEW — the injected authority (D8)                   (S4)
crates/hux-state/src/{logic,stf,ledger}.rs    # the stake logic, bonds and slashes (D3, D4); as built,
                                              # beside the other built-in logics, not a stake.rs  (S4)
crates/hux-node/src/authority.rs              # NEW — SetAuthority, the validator set's (D8)        (S4)
crates/hux-state/src/params.rs                # parameters read from state (D6)                     (S5)
crates/hux-signer/src/{server,client}.rs      # NEW — the signer as a process, a Unix socket (D7)   (S7)
crates/hux-node/src/{main,config,http}.rs     # NEW — the binary, its config, /metrics (D9, D11)    (S8, S9)
crates/hux-node/src/tool/                     # NEW — keys, registration, genesis (D7, D9)          (S8)
scripts/devnet.sh                             # NEW — the launcher: 4 validators, 4 signers (D9)     (S8)
scripts/g7-gate.sh                            # NEW — the gate suite, as g6-gate.sh (D13)           (S12)
scripts/check-critical-path.sh                # NEW — G7-T5, the dependency audit (D13)             (S12)
docs/11-research/v1-report.md                 # NEW — the research report (D12)                     (S14)
docs/08-security/v1-self-review.md            # NEW — the self-review (D16)                         (S14)
```

Layering is unchanged: `hux-node → {hux-network, hux-state, hux-signer, hux-consensus} →
hux-types → hux-crypto`. `hux-state` stays below `hux-consensus`. What it needs of the validator
set it is handed (D8).

## Decisions

Part A, the economy:

| ID | Question | Proposed answer | Why |
|---|---|---|---|
| **D1** | What is HUX? | A label, `H("huxplex:label:v1", "HUX")` under a new hash domain, created at genesis as every label is. The only supply change in v1 is a burn of HUX: no mint, so no block rewards (ADR-0027 §2) | v1 scope asks for a burn instrument, not an emission model; a mint is a monetary policy v1 does not need |
| **D2** | How is a fee paid and burned? | `fee = gas_price × (bytes×1 + inputs×10 + outputs×5 + wasm_gas×2 + causal_complexity×3)`, over the `TxWeight` the body declares. HUX inputs exceed HUX outputs by at least the fee; the whole difference is burned. Check 9 becomes per-label conservation except HUX, which must fall by at least the fee. Burned HUX is metered per block | No layout change (the imbalance is the fee); fee-model's own scalar; a genesis `gas_price` of 0 keeps every existing chain and pin |
| **D3** | What is a bond? | A HUX resource under `STAKE_LOGIC_V1 = H(builtin-logic, "stake")`, `data = Codec(ValidatorId)`, created only at genesis; each validator holds at least `min_bond` or the genesis check refuses the chain. **Not spendable by its owner in v1**; votes are not stake-weighted | The set is static (ADR-0026, D6), so there is nothing to unbond into and no unbonding period, which would be a time lock (owner's decision: none in v1) |
| **D4** | How is a validator slashed? | A transaction consumes its bonds and burns them; its proof is **`LogicProof` kind 4, `Evidence`**: `DoubleSign` (G6) or the new **`CausalRegression`** (the signed `PrePrepare`, the proposed header, the parent header; the parent's `Commit` QC first listed here was dropped by [ADR-0027's amendment](../adr/0027-g7-economy-and-devnet-foundations.md#amendment--2026-12-29-the-causal-regression-evidence-carries-no-certificate): the header already binds its parent by hash). Anyone may submit; no witness; a bond burns once (its nullifier) | A transaction carries evidence without changing the frozen `Block`; under D5 a stamp is judged from two headers, so causal regression becomes provable |
| **D5** | What is a valid causal stamp? | Exactly one `vclock` entry, shard 0, the parent's plus one; the HLC never below the parent's (D8 of G6) | The owner's choice: HRM §8's frontier for one shard; honest proposers and every test chain already stamp this way |
| **D6** | How are parameters voted? | `gas_price`, `min_bond` and the block limits live in one state resource under `PARAMS_LOGIC_V1 = H(builtin-logic, "parameters")`, quantity 1. A change consumes it and creates the next; its proof is **`LogicProof` kind 5, `Quorum`**: witnesses by ⌊2n/3⌋ + 1 distinct validators' registered `Transaction` keys over the body. In force from the next block: each block is checked under its parent state's parameters. *Amended at S5 by the owner's decisions:* a change owes no fee, nor does a slash, and a change whose per-block limit falls below the per-transaction limit in any dimension is refused (`ParametersUnsafe`); *as built:* kind 5's program is the signers' ids, strictly ascending, witness `i` theirs | The owner's choice: validators vote. A transaction is the tally, so no message type, topic or context is new, and no activation height is scheduled |
| **D7** | How are keys held? | **The signer becomes a process**, answering over a Unix-domain socket; the node holds no vote key. Offline tooling derives each epoch's vote keys from the master seed and makes the registration with the cold identity key. **The identity key's HD path** is fixed (open item 3). **A registration binds a `Transaction` key** (open item 1): a new field, so the registration's golden vector and chain-spec hashes are re-pinned. *As built in S1:* an SLH-DSA seed is the HKDF-SHA-256 expansion (label `huxplex:bip32:slh-dsa-seed:v1`) of the BIP32 child at its path; the identity key is at `m/44'/931931'/2'/0'/0'`, a chain's `Transaction` key at `m/44'/931931'/0'/{c}'/0'`; the `Transaction` key may not be one of the registration's vote keys, and a spec refuses any key two validators register; the signing context stays `validator:registration:v1`, since nothing was deployed under G6's layout and a G6 registration does not decode as a G7 one. DHT records move onto the bound key in S10, with discovery | ADR-0014 rules 3 and 4 in full; open items 1 and 3 were due by G7. HKDF-SHA-256 is the suite's KDF already, so no primitive is added; one key per role keeps a witness from counting twice |
| **D8** | How does the ledger check evidence and quorums without knowing consensus? | `Ledger` takes an **`Authority`** from its caller: verify a piece of evidence, verify a quorum of witnesses, name a validator's bonds. `hux-node` builds it from the chain spec, whose hash genesis pins, so it is a pure function of the chain | Keeps `hux-state` below `hux-consensus` (layering); the ledger already takes finality from its caller (G3 D12) |

Part B, the devnet:

| ID | Question | Proposed answer | Why |
|---|---|---|---|
| **D9** | What is the devnet? | A `hux-node` binary (`keys`, `register`, `genesis`, `run`) with one configuration file; `scripts/devnet.sh` starts 4 validators and 4 signers as processes on localhost, injects crash-restarts and scrapes metrics. Arguments parsed by hand; the configuration in TOML (one new dependency, reviewed and pinned) | The owner's choice: processes on one machine. A configuration file is what an operator edits; a hand-rolled argument parser keeps `clap` out |
| **D10** | How does a node join, and from what? | **G7-T2:** a fresh node syncs from genesis over the block protocol from archival peers (devnet nodes do not prune unless configured to). **G7-T3:** a node restored from a pruned snapshot file computes the same roots as one replaying the full history | G3 built pruning and snapshots locally; this proves them across processes and the network |
| **D11** | How are metrics served? | `GET /metrics` on a localhost port: G6's OpenMetrics text plus state growth per height (state size on disk, live resources, nullifiers), burned HUX, slashes, parameter changes, and parallel validation time and workers per block. A minimal HTTP/1.1 responder on tokio, no HTTP crate | Serving is all G6 left; one read-only route does not justify an HTTP stack in the trusted base |
| **D12** | What makes the report publishable? | The launcher scrapes every node every 10 s into CSV during the 24-hour soak. A script outside the trusted base plots it. `docs/11-research/v1-report.md` states the method, the machine, the numbers and their limits: PQ signature overhead (bytes and verify time, per block and per message), block time, parallel speedup (G4-T5's figures and the devnet's validation times), state growth with and without pruning, the burn. Answers v1 scope's open question on what the report contains | The exit names the metrics; the report says how each was measured |
| **D13** | How is G7 checked in CI? | `scripts/g7-gate.sh` runs G7-E1…E4, G7-T2, G7-T3 and a short process devnet by name, rows held to `fn g7_` counts as `g6-gate.sh`. **G7-T5**, `scripts/check-critical-path.sh`, reads `cargo metadata` and fails if a package whose name contains `identity`, `visa`, `agent`, `intent` or `connector` is reachable from `hux-consensus`, `hux-state`, `hux-vm` or `hux-node`; a step of the static-gates job, from then on | §4.2 and the action plan's "enforced in CI from this point forward" |
| **D14** | What is the 24-hour soak? | Four validators and four signers as processes, transactions flowing (payments, programs, fees), a crash-restart every few minutes in rotation, a slash and a parameter change during the run, a fifth node joining from genesis and one from a snapshot. Pass: no two tips disagree, the chain advances every interval, RSS and state size bounded, every node's roots equal at the end | G7-T1 verbatim, on the code that ships |
| **D15** | Do the G6 follow-ups enter v1? | **Yes, two:** re-broadcast resends the current round only, and a node's `Commit` votes of the height below (D42 showed resending every round amplifies an overload); the mempool topic is judged as the consensus topic is (D40). Each a decision of its own with a test, in S11 | A 24-hour soak on processes is where an overload or a gossip storm would show |
| **D16** | What is the security self-review? | `docs/08-security/v1-self-review.md`: the consensus and crypto path read against its specs and threats, each finding fixed or recorded. It includes the Quint and Tendermint TLA+ specifications read against the core, which G6 could not fetch (to be retried through the web-fetch agent) | §4.4; the G6 risk table's open item |
| **D17** | How does the mempool treat the economy? (added at S6, 2026-12-29; **the owner's two decisions**, each the recommended option) | **The fee is a floor, not a priority:** admission requires at least the fee at the price in force (check 9, already the STF's), and the pool stays first-in first-out. **Slashes and parameter changes are held outside the caps and offered first:** a transaction that `stf::is_fee_exempt` (kind 4 or 5, the STF's own test, so the two cannot disagree) is not refused as `Full`, does not count towards the caps, and `Mempool::select` takes the pooled ones, in arrival order, before any other. Every other admission step applies: it is pooled only if its evidence convicts or its quorum is met, and its nullifier is claimed, so at most one slash per validator and one change are pooled, *n* + 1 over the caps | Neither kind owes a fee (S5), so a full pool was the one way left to keep either out: anyone could hold off a slash, or a quorum's change, with a flood of cheap valid payments. The claims already bound what the exemption admits, so no second cap is needed. Every fee is burned and v1 pays proposers nothing, so fee order would profit no one, while replace-by-fee and eviction would be new ways to push others out; priority is for after v1 |
| **D18** | How does the node reach its signer, and what if it does not answer? (added at S7, 2026-12-30; **the owner's three decisions**, each the recommended option) | **One client, an owner-only directory:** `hux-signer run` serves its log on `signer.sock` in a directory it creates mode 0700, or refuses one any other user may enter; the socket is 0600 and owned by the directory's owner; a live socket is refused, a stale one replaced. It serves one connection at a time: a second is told `Busy` and closed while the first is open. **The protocol** (`hux_signer::wire`): canonical-codec frames behind a 4-byte big-endian length, the bound read before anything is allocated (1 KiB a request, 16 MiB an answer); a `Hello` first, naming the protocol version, the network and the validator, or the signer answers `Mismatch` and closes; then `Sign` and `SignedAt`, answered by the guard exactly as in process. A malformed frame ends the connection, never the signer; a failure of the signer's own log ends the signer, as it ended the node at G6. **Unreachable is not refused:** a new `SignerError::Unavailable` (no answer, a broken connection, `Busy`, a remote log failure) delays what it was asked for, counted in `Status.signer_unreachable`; the engine never faults on it. A vote or proposal not answered is asked for again every `SIGNER_RETRY` (250 ms) while the core is still at its height and round, and dropped once the core has moved on. It cannot simply be skipped: the core goes on as if it were sent, and no round times out before a quorum of votes is seen, so a quorum that needs it (a validator alone, or a set with no slack) would wait forever, even after the signer came back. *Found at S7 by the mid-height engine test, built first as a skip.* A height is not started until the signer answers `SignedAt`, since a core without the signer's memory of the height could prevote against its own lock: the engine clears its core and asks again every `SIGNER_RETRY`. A re-broadcast not answered is skipped until the next interval. The client reconnects on its next request; it waits at most 2 s for an answer, and checks every vote answered names its validator, slot and block. A signer for another validator (`WrongStore`) or an answer that does not match (`Corrupt`) is fatal: that is a misconfiguration or a compromised signer, not an absence. **Keys enter offline:** `hux-signer import` writes one epoch's seed into the log before the signer runs; `hux-signer run` reads no key file. **The limit:** any process of the same user can connect when the node is not connected, and push the guard's high-water mark ahead with signatures for slots not yet reached; the guard still never signs twice for a slot, but the validator could be kept from voting until the chain passes that mark. A 0700 directory keeps other users out; keeping out one's own processes needs another user, or credentials checked on the socket, after v1 | ADR-0014 rule 3 and ADR-0027 §6: the vote key leaves the node's address space, so a compromised node cannot sign what the guard refuses. Asking again is safe, since the guard resends an identical request's stored vote, so an absence is waited out rather than fatal; a crashing signer then costs a validator its votes for a few rounds, not its node. One client is all a validator has, and refusing a second keeps two nodes from sharing a key by accident. std alone (`UnixStream`, a thread per connection) adds no dependency to the trusted base |

## Tasks

| Task | What | Done when |
|---|---|---|
| **S1** ✅ | **Keys** (D7): the identity key's HD path (crypto spec); the `Transaction` key in the registration; ADR-0026's amendment; golden vectors re-pinned | The registration's golden re-pinned, the G6 bytes kept and refused at decode; identity keys derived reproducibly from a seed, pinned by an independently computed vector; a malformed `Transaction` key, one that is a vote key, or one two validators register, each refused by name. *Done 2026-12-29.* |
| **S2** ✅ | **The stamp** (D5): the ledger refuses any stamp but shard 0's counter plus one; `Evidence::CausalRegression`, checkable from headers | Every refusal by name; every existing replay pin unchanged; causal-regression evidence verified and refused by name (wrong parent, valid stamp, not a PrePrepare, another proposer, a header the vote does not sign; *amended*: "uncertified parent" became a parent other than the one the header names, as the evidence carries no certificate). *Done 2026-12-29.* The rule is written once, `CausalStamp::check_successor`, and the ledger, the evidence and the proposing engine share it. A node building evidence from a regressing proposal it receives is S4's, with G7-E3. |
| **S3** ✅ | **HUX, fees, burn** (D1, D2): `fee.rs`, check 9 amended, burn metered | **G7-E1** green; G3's and G4's gates and pins unchanged at `gas_price` 0. *Done 2026-12-29.* `HUX_LABEL` in a new hash domain, `huxplex:label:v1`, pinned; `gas_price` a genesis field of `LedgerParams` (0 in the devnet's) until S5 reads it from state; check 9 refuses HUX rising (`Unbalanced`), a burn under the fee (`Underpaid`) and a fee past `u128` (`FeeOverflow`); a block's burn is `StateChanges::burned`, returned by `apply_block_on` and metered (`hux_burned_total`); `builder::paying` pays at least the fee by a bounded fixed point. G7-E1 in `hux-state/tests/fee.rs` |
| **S4** ✅ | **Authority, bonds, slashes** (D3, D4, D8): `Authority`, kind 4, the stake logic, the genesis bond check | **G7-E2**, **G7-E3** green; kind 4's golden vector; a slash without evidence, with forged or foreign evidence, or for a burned bond refused by name. *Done 2026-12-29.* Kind 4 keeps the frozen proof layout (witness 0, the evidence as the program), pinned by `transaction_slash_v1.hex`. **Refined as built**, each flagged to the owner: one bond per validator, so a slash is exactly one input, its evidence, nothing created and no witness, and burns the whole bond, fee included (D3, D4 said "bonds"); the authority names the chain spec and the validators and verifies evidence, while bonds are read from state (D8 said it would name them); genesis also refuses a bond too small to pay its own slash's fee (`BondBelowFee`); `min_bond` is a `LedgerParams` field, 0 in the devnet's, until S5. The engine slashes each new piece of evidence while the bond is live, and convicts a proposal the ledger refuses for its stamp. G7-E2 in `hux-state/tests/stake.rs`, `hux-node/tests/engine.rs` and live in `tests/gate.rs`; G7-E3 in the first two |
| **S5** ✅ | **Parameters** (D6): the parameters resource, kind 5, the ledger reading its parent's parameters | **G7-E4** green; kind 5's golden vector; a short quorum, a duplicate signer and a non-validator refused by name. *Done 2026-12-29.* The parameters resource (`PARAMETERS_LOGIC_V1`, `PARAMETERS_LABEL`, quantity 1, `Codec(Parameters)`) pinned by `parameters_v1.hex`; kind 5 by `transaction_parameters_v1.hex`. Check 10 refuses an unsorted quorum, a repeated signer, a non-validator, a short quorum and a bad signature, each by name; check 3 a change of the wrong shape; check 8 parameters created outside a change, malformed or unsafe. **The owner's decisions** (ADR-0027 amended): slashes and changes owe no fee, `BondBelowFee` removed; a change must be safe. **Refined as built**, each flagged to the owner: the ledger finds the parameters in force by one scan on first use after opening, then keeps them in step on every commit, so no store format changes; `Ledger::params()` stays the configuration and `Ledger::parameters()` is what is in force; the mempool keeps no parameters of its own and reads the latter at admission, re-validation and selection; `min_bond` is recorded but binds only genesis. G7-E4 in `hux-state/tests/parameters.rs` and, through consensus, in `hux-node/tests/engine.rs` |
| **S6** ✅ | **The node and the economy**: the mempool and the builder price fees; the engine submits slashes for evidence it holds; the fuzz targets cover kinds 4 and 5 | The live cluster pays fees, slashes a two-faced validator and changes a parameter, in a test. *Done 2026-12-29.* Three of the four parts came earlier: the builder's fee (`builder::paying`, S3), the engine's slashes (S4), kinds 4 and 5 seeded into `decode_transaction` (S4, S5). **The owner's two decisions** (D17): the fee is a floor, not a priority; slashes and parameter changes are held outside the mempool's caps and proposed first, by `stf::is_fee_exempt`, the STF's own test. **The live test**, `g7_s6_the_live_cluster_pays_fees_slashes_and_changes_a_parameter` (`hux-node/tests/gate.rs`): G6-T1's two-faced validator on a chain bonded at genesis and pricing gas at 1; payments burn their fees, the bond burns, the honest three raise the price to 2, in force on every node from the next block (read through the new `Validator::parameters`); a payment at the old price is refused everywhere and payments at the new one commit; each ledger, recounted, has one slash, one change, and every payment paying the price in force at its height. 15 of 15 runs locally and 15 of 15 beside eight CPU burners. **The fuzz target** `economy_block`, a fifth oracle: `parallel_block`'s property on blocks of signed fees, slashes and changes, valid and refused, on a governed chain at genesis and after a committed change; three seeds reach its canary; 300 s locally, 43,631 inputs, no finding. In the mempool tests, a slash and a change admitted to a full pool and offered first, at most one of each per claim, and claimed exemptions refused by name. 9 mutants, all caught. Workspace: 795 passed · 0 failed · 64 ignored locally |
| **S7** ✅ | **The signer as a process** (D7) | G6-T3's guard tests against the process: a node SIGKILLed mid-request, the signer SIGKILLed mid-write; never two signatures for one slot. *Done 2026-12-30.* **The owner's three decisions** (D18): an absent signer delays a vote and never stops the node; one client, in an owner-only directory; keys imported by a separate command. **Built:** the `hux-signer` binary (`import`, `run`); `hux_signer::wire` (bounded canonical frames, a `Hello` naming version, network and validator); `Server` (one client, `Busy` for a second, a malformed conversation ending the connection only); `RemoteSigner` (greets at once, 2 s timeout, reconnects, refuses an answer that is not what it asked); `SignerError::Unavailable`; in the engine, `Status.signer_unreachable`, a height start deferred until the signer answers `signed_at`, and unanswered votes and proposals asked for again every `SIGNER_RETRY` while their round lasts. **Found and fixed during S7:** a vote skipped for an absent signer was lost for good, and a quorum that needed it waited forever (no round times out before a quorum of votes); a surviving mutant led to the mid-height engine test that showed it, and D18 now retries. `WrongStore` from `sign` is now fatal. **G6-T3 against processes** (`hux-signer/tests/process.rs`): the signer process SIGKILLed mid-request and at startup, 20 kills (16 cut a run short, the vote in flight stored 9 times); a node process SIGKILLed mid-request, 20 kills (14 cut it short, the vote in flight stored 14 times); after every kill the log is checked against everything ever answered, and no slot was answered twice; a killed node's connection frees the signer within a second. **Live** (`hux-node/tests/gate.rs`), `g7_s7_a_validator_whose_signer_stops_loses_votes_not_its_node`: one of four validators signs through a socket; its signer stops and comes back; the node never faults and the same log signs again. Engine tests: a signer lost between heights, mid-height and at the first start, each waited out and resumed within two retries, and a signer for another validator stopping the engine. The server tests, 9, include a lying signer. Repeat runs: the process, server, live and engine suites 15 of 15 each, and 15 of 15 beside eight CPU burners (the live test after one fix to the test: it read the signer's log after the others had moved on, and a log keeps only the last two heights; the server suite then 30 of 30 loaded after one fix to a test race on macOS). 16 mutants, all caught (one only after the retry fix); one more, the deferral's clearing of an already-cleared core, is equivalent. Workspace: 813 passed · 0 failed · 64 ignored locally |
| **S8** | **The binary and the launcher** (D9): `hux-node` subcommands, configuration, `scripts/devnet.sh` | A 4-validator devnet of processes started from nothing by the launcher finalizes blocks with transactions |
| **S9** | **Metrics served** (D11) | `/metrics` read by a test and checked against the node's own report; state-growth series present |
| **S10** | **Joining** (D10): **G7-T2**, **G7-T3**; DHT records signed with the registration's `Transaction` key (D7, open item 1) | Both green across processes; a validator's record under any other key refused by name |
| **S11** | **The G6 follow-ups** (D15) | Each with its test; the loaded gate runs no worse than before |
| **S12** | **Gate suite and CI** (D13): `g7-gate.sh`, `check-critical-path.sh`, the CI steps | Green on the three-architecture matrix; G7-T5 fails on a seeded violation |
| **S13** | **The 24-hour soak** (D14): **G7-T1** | One 24-hour run green, its data kept |
| **S14** | **The report, the self-review, the specs, the close** (D12, D16): **G7-T4**; every §2 box ticked with its evidence | The report published; the self-review done; v1 scope 21 of 21 |

## 🎯 Gate tests

The action plan's five, and four for the economy they do not reach:

| ID | Property | Shape that matters |
|---|---|---|
| **G7-T1** | **24-hour soak**: 3–5 nodes produce and finalize blocks for ≥ 24 h with zero safety faults and no unbounded memory or state growth | Processes, not tasks (D14); faults, fees, a slash and a parameter change during the run |
| **G7-T2** | **A new node syncs from genesis** to the head and reaches an identical `state_root` | Across processes, while the devnet keeps producing |
| **G7-T3** | **Restart-from-snapshot equivalence**: a node restored from a pruned snapshot produces the same roots as one replaying full history | The snapshot from a running devnet node, the restored node joining it |
| **G7-T4** | **The research report is publishable**: PQ signature overhead, block time, state growth and execution speedup exported, plotted and written up | From the 24-hour soak's data (D12) |
| **G7-T5** | **Zero agent-economy code on the consensus-critical path**: a dependency audit, in CI | Fails on a seeded violation (D13) |
| **G7-E1** | **Fees burn, and nothing else changes supply**: every label balances exactly except HUX, which falls by at least each transaction's fee; a block's burn equals the sum of its transactions' | Property test over random transactions and prices; refusals (underpaid, burned non-HUX) by name |
| **G7-E2** | **A double-sign is slashed, once**: evidence of a double-sign burns the offender's bonds; a second slash, a forged piece of evidence and an honest validator's bonds are refused | In the ledger and in the live cluster, from G6's two-faced validator |
| **G7-E3** | **A causal regression is slashed from headers alone** | Evidence built from a regressing proposal and checked by a node that never held the parent's state |
| **G7-E4** | **A parameter changes only with a quorum, from the next block** | ⌊2n/3⌋ + 1 distinct validators' `Transaction` keys; one short, a duplicate, a non-validator each refused; the block after inclusion checked under the new value, the block of inclusion under the old |

**Exit** (action plan): all of v1 scope §2 checked; the report published; G7-T5 enforced in CI
from this point forward. Green in CI on the three-architecture matrix (standing rule #1); the
24-hour soak locally, its data kept.

## Risks

| Risk | Mitigation |
|---|---|
| The economy's rules are consensus rules: a bug in a fee, a slash or a parameter change forks the chain | Each in the STF with its refusals by name; G7-E1…E4; kinds 4 and 5 in the fuzz targets; named mutants; the 24-hour soak runs on them |
| Re-pinning the registration (D7) silently moves a hash something depends on | One commit for the re-pin, every moved vector listed in it; chain-spec hashes are devnet-only |
| A 24-hour run fails at hour 20 and costs a day per attempt | The launcher keeps data and stall reports; process-level runs of an hour first; the faults that broke G6's 1-hour soak are already fixed |
| The process devnet races where the in-process one did not (G5's and G6's lesson) | Wait on conditions; ≥ 15 runs locally; loaded runs beside CPU burners (D42); mutation-checked |
| The report is thin because a metric was never collected | D12's list fixed before S13; the launcher scrapes every metric from the first hour |
| A dependency for TOML enters the trusted base | One crate, pinned, under `cargo deny`; the argument parser hand-rolled |
| The scope grows during the gate | v1 scope §5: anything not in §2 is out by definition; SNTNC is not built |

## Open for the owner

1. ~~**Accept ADR-0027**~~: **accepted by the owner 2026-12-29, as proposed**:
   - (a) HUX burned as fees, no mint, no block rewards;
   - (b) stake bonded at genesis, never unbonded in v1, burned by evidence carried in a
     transaction;
   - (c) parameters changed by a quorum transaction signed with registered `Transaction` keys,
     in force from the next block;
   - (d) the tightened stamp;
   - (e) the signer as its own process, with offline keys;
   - (f) the devnet as processes, launched by a script.

   S1 started the same day.
2. ~~**D8–D16**~~: taken as written on 2026-12-29, under the owner's standing delegation of
   review choices. Any that a task finds wrong is amended in this file, in the commit that finds
   it, and flagged.
3. **No time lock is needed** by this plan: bonds are never unbonded in v1 (D3), and parameter
   changes take effect at the next block (D6). If either changes, it comes back to the owner.
