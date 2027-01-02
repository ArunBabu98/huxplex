# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Pre-1.0 note: while the version is `0.x`, the API and protocol are unstable and may change in
> any release. Breaking changes will still be called out under **Changed**/**Removed**.

## [Unreleased]

### G7 — Devnet, the v1 exit gate, in progress
Plan: [`docs/18-implementation-plan/09-g7-devnet.md`](docs/18-implementation-plan/09-g7-devnet.md).

#### Added
- **ADR-0027** (accepted 2026-12-29, as proposed; its four framing choices the owner's):
  - One G7, the economy first: HUX, fees, stake, slashing and parameters are built before the
    devnet, so the 24-hour soak runs on them. v1 is not split.
  - HUX is a label created at genesis. A fee is `gas_price` times fee-model's weight scalar, paid
    as a HUX imbalance and burned whole; no mint, no block rewards. It amends ADR-0024 §4.
  - Bonds are HUX under a stake logic, created at genesis and never unbonded in v1. A slash is a
    transaction carrying evidence (`LogicProof` kind 4): a double-sign, or a causal regression,
    provable from two headers.
  - Parameters (`gas_price`, `min_bond`, block limits) live in state and change by a transaction
    witnessed by ⌊2n/3⌋ + 1 validators (`LogicProof` kind 5), from the next block.
  - The causal stamp is exactly one `vclock` entry, shard 0, the parent's plus one.
  - The signer runs as its own process; the seed and identity key stay offline; the identity key
    gets its HD path; a registration binds a `Transaction` key. It amends ADR-0026.
  - The devnet is processes on one machine; the 24-hour soak runs locally.
- **S1 · a validator's keys** (D7):
  - The `Identity` key has an HD path: an SLH-DSA seed is the HKDF-SHA-256 expansion of the BIP32
    child at its path (`derive_slh_dsa_seed_at`), and a validator's identity is at
    `m/44'/931931'/2'/0'/0'`. Its KAT was computed by an independent implementation. Closes open
    item 3.
  - `hux_signer::keygen` derives the identity key and each chain's `Transaction` key
    (`m/44'/931931'/0'/{c}'/0'`) on the offline machine.
- **S2 · the stamp** (D5):
  - `CausalStamp::check_successor`, the stamp's rule written once: exactly one `vclock` entry,
    shard 0's counter plus one, and an HLC that does not fall. Faults by name in `StampFault`:
    `HlcRegression`, `ForeignShard`, `NotNext`, `Exhausted`. The ledger, the evidence and the
    proposing engine share it. Closes open item 6 (HRM spec §8's frontier, for one shard).
  - `Evidence::CausalRegression` (kind 2): a proposer's signed `PrePrepare`, the header it signs
    and that header's parent, whose stamps do not follow. It is checked from the two headers and
    the validator set alone, refused by name when it is not one (`NotPrePrepare`,
    `HeaderNotProposed`, `ProposerMismatch`, `WrongParent`, `StampFollows`), pinned by
    `evidence_causal_regression_v1.hex` and seeded into the `decode_evidence` fuzz target. The
    pipeline, the consensus store and the metrics take it; its slot's tag (`0x82`) keeps it apart
    from a double-sign at the same height and round.
  - **ADR-0027 amended** (2026-12-29, no decision moved): the causal-regression evidence carries
    no `Commit` certificate for the parent. The signed header binds its parent by hash, whether
    the parent was committed does not change the offence, and the certificate would be up to
    630 KB. The plan's D4 and S2 are amended to match.
- **S3 · HUX, fees, burn** (D1, D2):
  - `HUX_LABEL = H(label, "HUX")` in a new hash domain, `huxplex:label:v1` (appended to the
    registry), pinned as `9633bcc1…56275914` (`hux_state::fee`).
  - `fee = gas_price × scalar_weight`, fee-model's scalar over the declared `TxWeight`;
    `LedgerParams::gas_price`, 0 in the devnet parameters, until S5 moves it into state.
  - `CheckedTx::burned`, `StateChanges::burned`: a transaction's burn (Σ HUX in − Σ HUX out) and
    a block's (their sum). `Ledger::apply_block_on` returns the block's burn; the node keeps it
    in each height's record (`BlockCost::burned`) and renders `hux_burned_total`.
  - `builder::paying`: builds a transaction that burns at least its own fee, by a fixed point
    bounded at `MAX_FEE_ROUNDS` (`BuildError::FeeDiverged`, `FeeOverflow`).
  - **G7-E1** (`hux-state/tests/fee.rs`): at four prices, random blocks of fee-paying transfers
    with forgeries refused beside them; every label but HUX keeps its supply, HUX falls by
    exactly the burns, and a block's burn is the sum of its transactions'.
- **S4 · authority, bonds, slashes** (D3, D4, D8):
  - `LogicProof::Evidence` (kind 4) on the frozen proof layout: witness 0, the program the
    evidence's canonical encoding; any other shape refused by the decoder. Pinned by
    `transaction_slash_v1.hex` and its `.txid` (a slash carrying `evidence_v1.hex`'s
    double-sign) and seeded into the `decode_transaction` fuzz target.
  - `hux_state::authority`: the `Authority` a ledger checks evidence under (the chain spec it is
    for, the validators, `verify_evidence`), `NoAuthority` by default; `Ledger::set_authority`.
    `hux_node::authority::SetAuthority` is the validator set's, which the engine gives its
    ledger.
  - The stake logic: `STAKE_LOGIC_V1 = H(builtin-logic, "stake")`, `logic::bond`, `is_bond`,
    `bond_validator`. A bond is HUX naming a validator; one per validator, at genesis only.
  - The STF takes slashes: `SlashShape` (check 3), `SlashNotOffender` (check 6), `OutputBond` and,
    at genesis, `OutputMalformedBond` (check 8), `BadEvidence` (check 10, never memoised);
    `validate_under`, `PendingState::apply_under`.
  - Genesis holds bonds to the authority: `AuthorityMismatch`, `BondForNonValidator`,
    `SecondBond`, `BondBelowMinimum`, `BondBelowFee` (removed at S5), `Unbonded`.
    `LedgerParams::min_bond`, 0 in the devnet parameters.
  - `builder::slash`. The engine slashes each new piece of evidence, its own or received, while
    the offender's bond is live (`Status::slashes`), and re-slashes kept evidence on opening. A
    proposal the ledger refuses for its stamp becomes `Evidence::CausalRegression` against its
    proposer, kept, gossiped and slashed.
  - **G7-E2**: in the ledger (`hux-state/tests/stake.rs`), deterministically in the engine
    harness, and live from G6's two-faced validator on a bonded chain (`hux-node/tests/gate.rs`):
    the bond burns once, whole; a second slash, forged evidence and an honest bond are refused.
    **G7-E3**: a regression's slash, from headers no ledger here held, in the ledger and in the
    engine.
- **S5 · parameters** (D6):
  - The parameters resource: `PARAMETERS_LOGIC_V1 = H(builtin-logic, "parameters")`,
    `PARAMETERS_LABEL = H(label, "parameters")`, quantity 1, `data = Codec(Parameters)`
    (`gas_price`, `min_bond`, `block_limits`), pinned by `tests/vectors/parameters_v1.hex` and
    the two hashes (`hux_state::logic::parameters_resource`, `read_parameters`;
    `params::Parameters`, `LedgerParams::governed`, `governed_by`).
  - `LogicProof::Quorum` (kind 5) on the frozen proof layout: witness 0, the program the
    signers' `ValidatorId`s, canonical and at most `MAX_VALIDATORS`; witness `i` is
    `signers[i]`'s. Pinned by `transaction_parameters_v1.hex` and its `.txid`, and seeded into
    the `decode_transaction` fuzz target.
  - The STF takes parameter changes: `QuorumShape` (check 3); `OutputParameters`,
    `OutputMalformedParameters`, `ParametersUnsafe { dimension }` (check 8); `QuorumUnsorted`,
    `QuorumDuplicateSigner`, `QuorumNonValidator`, `QuorumShort { signers, needed }`,
    `QuorumBadSignature` (check 10). `Authority::transaction_key`, the key a registration binds;
    `authority::quorum`, ⌊2n/3⌋ + 1, tested equal to consensus's.
  - `Ledger::parameters`: the parameters in force, its configuration with the state's governed
    values over it, found by one scan on first use and kept in step on commit. Each block, and
    the mempool, is judged under its parent state's. Genesis refuses a second parameters resource
    (`SecondParameters`), and its own `min_bond` decides the bond rules.
  - `builder::change_parameters`. **G7-E4** in the ledger (`hux-state/tests/parameters.rs`) and
    through consensus in the engine harness: the block that includes a change is checked under the
    old values, the next under the new; a lowered block limit binds the next block.
- **S6 · the node and the economy** (D17, the owner's two decisions):
  - `stf::is_fee_exempt`: the one test, kind 4 or 5, by which check 9 waives the fee and the
    mempool lifts its caps, so the two cannot disagree.
  - `Validator::parameters`: the parameters in force at a running validator's tip.
  - **The live cluster pays fees, slashes and changes a parameter**
    (`g7_s6_the_live_cluster_pays_fees_slashes_and_changes_a_parameter`, `hux-node/tests/gate.rs`):
    on a chain bonded at genesis and pricing gas at 1, beside G6-T1's two-faced validator,
    payments burn their fees, the adversary's bond burns, and the three honest validators raise
    the price to 2. From the next block it is in force on every node; a payment at the old price
    is refused everywhere, and payments at the new one commit. Each ledger, recounted, agrees: one
    slash, one change, each payment paying the price in force at its height. 15 of 15 runs, and 15
    of 15 beside eight CPU burners. The node fixture's `Chain::economy`, `fee_coin`, `pay_fee`.
  - **The `economy_block` fuzz target**, a fifth oracle: parallel validation against sequential,
    and a proposal against sequential application, on blocks assembled from signed fees, slashes
    and parameter changes, valid and refused, on a governed chain at genesis or after a committed
    change. Three seeds, each a valid block holding a slash and a change, reach its canary.
- **S7 · the signer as a process** (D18, the owner's three decisions; ADR-0014 rule 3, ADR-0027
  §6):
  - **The `hux-signer` binary.** `hux-signer import` writes one epoch's 32-byte seed into the
    signer's log, offline; `hux-signer run` serves the log on `signer.sock` in an owner-only
    (0700) directory, which it creates or checks, and reads no key file. Its options are parsed
    by hand; unknown, repeated and missing options are refused (exit 2).
  - **The protocol**, `hux_signer::wire`: canonical-codec frames behind a 4-byte length, bounded
    before anything is allocated (1 KiB a request, 16 MiB an answer). A `Hello` naming the
    protocol version, the network and the validator, then `Sign` and `SignedAt`, answered by the
    guard exactly as in process.
  - **`hux_signer::Server`**: one connection at a time, a second told `Busy`; a malformed
    conversation ends the connection, never the signer; a failing log ends the signer; a live
    socket is refused, a stale one replaced; a `Stopper` ends it from another thread.
  - **`hux_signer::RemoteSigner`**, the node's `VoteSigner` over the socket: it greets at once,
    so a wrong signer fails at startup; waits at most 2 s an answer; reconnects on the next
    request; and refuses any vote that does not name its validator, slot and block.
  - `SignerError::Unavailable`: the signer did not answer. Asking again is safe.
  - **The node waits out an absent signer**: `Status.signer_unreachable` counts the requests
    not answered, never the node's fault. A vote or proposal not answered is asked for again
    every `engine::SIGNER_RETRY` (250 ms) while its round lasts: skipped, it would leave a quorum
    that needs it waiting forever, since no round times out before a quorum of votes. A height
    is started only once the signer answers what it signed there, retried as often.
  - **G6-T3 against processes** (`hux-signer/tests/process.rs`): the signer process SIGKILLed
    mid-request and at startup, and a node process SIGKILLed mid-request, 20 times each, the log
    checked after every kill: no slot is ever answered twice, and a killed node's connection
    frees the signer for the next. The server's own tests (`tests/server.rs`): access, the
    greeting, one client, a broken conversation, a lost, a silent and a lying signer.
  - **Live**, `g7_s7_a_validator_whose_signer_stops_loses_votes_not_its_node`
    (`hux-node/tests/gate.rs`): one validator of four signs through a socket; its signer stops
    and comes back; the node never faults, and the same log signs again. In the engine tests, a
    lone validator's chain stalls while its signer is away and resumes within two retries, and a
    signer for another validator stops the engine at open.
- **S8 · the binary and the launcher** (D9, D19, the owner's three decisions):
  - **The `hux-node` binary.**
    - `keys new`, `peer`, `vote` and `load`, `register`, and `genesis` are offline tools
      ([`hux_node::tool`]). They make a validator's key directory, the signer's vote seeds,
      registrations, and a devnet's chain spec and genesis file.
    - `run` runs a validator from one TOML file. Its signer is reached through the socket; the
      node starts whether or not the signer is up, and stops gracefully on SIGTERM.
    - `load` posts payments of the genesis load coins.
  - **The configuration** (`hux_node::config`): a strict subset of TOML, read by about 170
    lines of our own (`config::subset`) and no dependency: flat keys whose values are strings,
    integers and single-line lists of strings. Every file it accepts is valid TOML. Unknown keys
    are refused by name and line, and relative paths are taken from the file's directory.
  - **The HTTP routes** (`hux_node::http`): `GET /status`, `POST /transactions` and
    `GET /metrics`, on loopback only. A responder of our own on tokio: bounded head and body, one
    request per connection, a 10 s limit. A small blocking client is used by `load` and the
    tests.
  - **The devnet genesis** (`tool::genesis`) carries the economy: every validator bonded, the
    parameters in state pricing gas, and the load coins. The genesis file is `GenesisConfig`'s
    canonical encoding.
  - `hux_crypto::entropy::fresh_secret`: the one door for new secret bytes, for keys made
    offline.
  - `Validator::client`, a `Client` that submits and reads status and metrics.
    `RemoteSigner::new`, a client that connects on its first request.
  - **`scripts/devnet.sh`**: `init`, `start`, `stop`, `kill`, `restart`, `status`. Guide:
    `docs/10-development/devnet.md`.
  - **The acceptance test**,
    `g7_s8_a_devnet_of_processes_started_from_nothing_finalizes_blocks_with_transactions`
    (`hux-node/tests/devnet.rs`). Four validators and four signers start from nothing and
    commit 16 payments, each once. A node is SIGKILLed and catches up; a signer is SIGKILLed,
    and its node keeps running and is served again on restart. After a graceful stop, every
    ledger agrees. The tools' own tests are in `hux-node/tests/tool.rs`, among them that no
    tool overwrites a file, and that at gas price 0 no payment recreates the coin it spends.
    The devnet test passed 15 of 15 runs, and 15 of 15 beside eight CPU burners; 19 mutants
    were all caught.
  - **Two parser bounds, tightened while testing.** The subset refuses a CR that ends the file,
    as TOML does. The HTTP parser looks for the head's end only within its first 8 KiB, so a
    head refused as too long is never read a byte later; it also refuses a repeated
    `Content-Length`.
  - **Two fuzz targets for the node's text parsers**, a sixth and seventh oracle.
    `parse_config` holds the configuration subset to the `toml` crate: whatever ours accepts,
    `toml` must read to the same values. `toml` is a dependency of the fuzz crate only, listed in
    `scripts/fuzz.sh`'s fuzz-only packages; nothing that ships parses TOML with it.
    `parse_http` holds the HTTP request parser to its own contract: once it answers for a prefix
    of the input, every longer prefix gets the same answer, and a body stays within its bound.
    Seeds: a devnet node's configuration and one using every escape; a `POST /transactions`, a
    `GET /status` and a `GET /metrics`.
- **S9 · metrics served** (D11, D20, the owner's three decisions):
  - **State growth.** After every commit, and once at start, the engine samples the ledger's
    sizes: live resources, spent nullifiers, and the store's size on disk. Each sample is kept
    in that height's record (`HeightCost::state`), and the latest is served as the gauges
    `hux_state_resources`, `hux_state_nullifiers` and `hux_state_disk_bytes`. The disk size is
    the ledger file's length as the filesystem reports it, free pages included.
  - **The economy's other two rules.** Each committed block's slashes and parameter changes are
    kept in its record (`BlockCost::slashes`, `changes`) and summed into `hux_slashes_total` and
    `hux_parameter_changes_total`, beside S3's `hux_burned_total`.
  - **Parallel validation.** Every ledger check of a block: its wall time, kept per block
    (`BlockCost::check_time`, `workers`) and summed into `hux_block_check_seconds_total`, with
    `hux_block_checks_total` and the latest check's `hux_block_check_workers`.
  - `StateStore::sizes()` and `StoreSizes` in `hux-state`, for redb and the memory store. Both
    counts are kept by the backend, so neither is a scan. `Validation::time`, the wall time of
    `Ledger::check_block_on`, the commit that may follow left out.
  - **Tests.** A store's sizes count exactly what a scan finds, after every block, on both
    stores, and redb's disk size is its file's (`hux-state/tests/redb.rs`). Every height's
    sample is recounted from the blocks, and the tip's is the store's own
    (`state_growth_is_reported_at_every_height`). The in-process slash and change tests check
    that the counters report them. Live, `/metrics` is read over HTTP from every node of the
    S6 cluster and matches its ledger and its own report. Across processes, each devnet node's
    `/metrics` serves its ledger's counts and its file's size. Each run 15 of 15, and 15 of 15
    beside eight CPU burners; 12 mutants, all caught.
- **S10 · joining** (D10, D21, the owner's three decisions):
  - **A follower** (`hux_node::follower`; `hux-node run` with `role = "follower"`): a full node
    that is no validator. It has no vote key, no signer and no mempool, joins no gossip topic,
    and answers a block request with no blocks. It catches up from the validators it has found,
    in turn (`hux_network::sync::catch_up`): each batch's certificates are checked against the
    set before any block is applied, and its own ledger checks each block. It meters what it
    applies as a validator does, and serves `/status` (`role follower`) and `/metrics`; its
    `POST /transactions` and `GET /snapshot` answer `503`, saying why.
  - **Validator records** (`hux_network::record`; wire spec §4 amended): keyed
    `hux/validator/` ‖ `ValidatorId`, naming the node's `PeerId` and address, signed with the
    registered `Transaction` key. Every node that knows the set refuses any other by name
    (`RecordRefusal`): a non-validator's, one signed by another key, one naming another peer,
    one with no valid address; when a peer stores it (and penalises that peer), when it fetches
    it, and when its own application publishes it. `hux-node record` signs one offline; a
    validator given one (`record` in its configuration) checks it at start, publishes it once it
    has a peer, and again every minute. A follower needs one bootstrap peer.
  - **Certified snapshots** (`hux_node::snapshot`): G3's snapshot and the tip's `Commit`
    certificate, served by a validator's `GET /snapshot`. `hux-node restore` reads one, offline,
    into a follower's empty data directory. It refuses one unless the certificate verifies
    against the chain spec's set and names the snapshot's block, and the state holds that
    spec's marker, before G3's restore checks the root. The marker check closes, for
    snapshots, a gap in vote signatures: they do not sign the chain spec, so a set holding the
    same keys would accept another chain's certificate.
  - The launcher: `init` signs each validator's record; `join DIR K [I]` lays out follower K
    and starts it, from genesis or from validator I's snapshot; `kill`, `restart`, `stop` and
    `status` take followers. The node's configuration gains `role` and `record`; a follower's
    may not name a signer, and a validator's must.
  - **Golden vectors and fuzzing.** `validator_address_v1.hex` (a validator record's value) and
    `certified_snapshot_v1.hex`, each with a freeze test; the decoders `decode_validator_address`
    and `decode_certified_snapshot`, so the fuzz job runs 24 targets.
  - **Tests.** **G7-T2** (process): a follower joined from genesis with validator 0 its only
    bootstrap finds all four validators by their records and follows, applying and metering
    payments; with validator 0 killed it still follows, and its ledger agrees with theirs from
    genesis. **G7-T3** (process): a follower restored from validator 2's snapshot holds no block
    at or below it, reaches the halted chain's tip, and holds the validators' state there (root,
    live resources, spent nullifiers); `restore` refuses a validator's configuration. In
    process: every record rule by name, live records found and forgeries refused, a validator
    refused a record it could not publish and its own found through the DHT, a follower's
    open (genesis, a restored tip, never another chain's), every certified-snapshot refusal,
    the role in the configuration, and the HTTP bounds. Each live and process suite 15 of 15, and 15 of 15 beside eight CPU burners; 25 mutants, 23 caught, the two survivors accepted (a fetched record filed under another key, which needs a raw Kademlia peer to reach; the follower's dial, which Kademlia's discovery makes redundant up to 32 peers).
- **S11 · the G6 follow-ups** (D15, D22, D23, the owner's three decisions; D24, proposed and accepted):
  - **A re-broadcast resends the current round** (D22): `Engine::rebroadcast` filters what it
    resends to the current round's votes and proposal, earlier precommits for a block, and the
    tip's `Commit` votes; see *Changed*.
  - **The mempool topic is judged** (D23): the driver holds each transaction's envelope until
    `Engine::on_transaction` answers `Forward` (the pool admitted it) or `Withhold`; the author
    of junk or a failed signature is penalised (`engine::transaction_offence`); see *Changed*.
  - **A follower publishes its metrics** (D24, proposed and accepted by the owner; found by
    this step's repeats): see *Changed*.
  - **Tests.** D22, deterministic: a validator leads a round, proposes, precommits its block, and
    is skipped on twice; each re-broadcast carries exactly the current round, the precommit for
    its block, and the tip's votes. D23: every refusal the pool really makes, mapped to its
    penalty or none (`tests/mempool.rs`); the engine's answer and penalties (`tests/engine.rs`);
    live, a sender reaching an observer only through a validator: its admitted payment crosses,
    its junk and forged payments never do, and the validator bans it (`tests/cluster.rs`). D24,
    in process: a node with validator 0's identity takes the follower's block request and never
    answers; the status and metrics are served at once while the catch-up waits (it failed on
    S10's code every time).
  - **Evidence**, the owner's choice: the gate's eight live tests on S10 (`bf90c5d`) and on S11,
    alternating run by run. Beside 8 CPU burners 15 of 15 each, mean 50 s both; beside 20, 3 of
    3 each, mean 78 s and 79 s. No worse, and no better: the gate's chains rarely fail rounds,
    where D22 saves traffic.
  - **Repeats:** cluster 15 of 15 and 15 of 15 beside 8 burners; the gate 15 of 15; devnet 15 of
    15, and 14 of 15 beside 8 burners, the one failure G7-T2's scrape of the follower, which D24
    fixes; with D24, devnet 15 of 15, and 15 of 15 beside 8 burners, and the follower suite 15 of 15 beside them. Mutation: 18 runs of 16 faults, one at a time, all caught (one
    by the compiler); five on D22's filter, ten on D23, one on D24 (the report never published
    after a catch-up, caught by G7-T2). Workspace: 848 passed · 0 failed · 64 ignored locally.
- **S12 · the gate suite and CI** (D13, D25, the owner's four decisions):
  - **G7-T5, `scripts/check-critical-path.sh`**, a step of the static gates from now on: no
    agent-economy code on the consensus-critical path. From `hux-consensus`, `hux-state`,
    `hux-vm` and `hux-node`, following what ships (normal and build dependencies, every target,
    every feature on), every crate of our own must be on a closed list (today's eight), and no
    package named for the agent economy (`identity`, `visa`, `agent`, `intent`, `connector`) may
    be reachable, bar third-party packages allowed by exact name with a reason
    (`libp2p-identity`, libp2p's transport peer keys, which the words alone had refused). A root
    missing fails. Its self-test runs first, every time: eleven throwaway workspaces through the
    real `cargo metadata`, each seeded violation refused by its own rule and the clean ones
    passed; eight mutants of the audit, all caught.
  - **`scripts/g7-gate.sh`**, a step of the test matrix: a row for every `fn g7_` (21 rows, 24
    tests, five crates), counts held in both directions as `g6-gate.sh`; the live and process
    tests twice per runner. The static-gates job installs the toolchain for `cargo metadata`.
  - **S7's node-kill test, its timing fixed** (`hux-signer`, `tests/process.rs`; the test only, and
    no check loosened). It failed twice in CI on its own calibration, never on a vote. On x86-64 it
    killed the calibration node between its last answer and its exit, and read that as cut short:
    it now waits for the exit. On macOS only 6 of 20 kills cut a node short: the time of a request
    included the process's start, so on a slow start the kills came too late (inferred: reproduced
    with a simulated slow start, not measured on a runner); it is now timed from the node's
    `ready`, and printed.
  - CI run 52824124750 green on x86_64, aarch64 and aarch64-darwin, both new steps included.
- **S13 · the soak, G7-T1** (D14, D26, the owner's four decisions):
  `hux-node/tests/devnet_soak.rs`, four validators and four signers as processes under steady load
  and bursts, a node or signer killed every few minutes, planned halts of two nodes,
  two followers joining, two parameter changes and a slash.
  - It fails on any disagreement, on 60 s without a block outside a planned halt, on a lost or
    foreign transaction, on a burn that does not match the HUX missing from the state, and on
    state, disk or memory that grows as it should not. Validator 3 is never killed, so a slow leak
    has a day to show.
  - `scripts/g7-soak.sh DIR` runs it for 24 hours from a clean commit and keeps its data;
    `g7-gate.sh` runs it for five minutes on every architecture. How to run and read it:
    `docs/10-development/devnet.md`.
  - Five minutes of it passed 30 of 30 repeats on arm64 macOS, 15 of them beside 8 CPU burners;
    eight mutants of its checks were each caught. A 90-minute rehearsal passed: 4,555 heights,
    6,050 transactions, none lost, 134 kills, memory level.
  - **The 24-hour run passed** on 2027-01-01 (`9224033`, release, arm64 macOS): 76,972 heights, one
    block each 1.12 s, never more than 2.0 s apart outside the four planned halts; 92,619
    transactions, none lost; 287 kills in rotation, all recovered; no disagreement; state flat and
    memory within its rule. CI run 52979385933 (the same commit) green on x86_64, aarch64 and
    aarch64-darwin.
  - It also showed a killed node's restart slowing as its ledger grows: 0.1 s at the start, 0.9 s
    (at most 3.0 s) at 1.5 GiB, because redb reads the whole file to repair it. redb's
    quick-repair would hold it near 0.3 s, but each commit would write about 1 MiB more for each
    4 GiB of ledger, so it stays off in v1 (D27, the owner's decision, 2027-01-01).
  - A node's memory counts as level up to what it holds with its caches full (128 MiB): redb
    empties its cache whenever its file grows, and refilling it is not a leak.
  - S7's `the_greeting_names_the_validator_and_network` failed on aarch64 in CI run 52968017928: it
    opened its next connection while the signer was still ending the last, and was rightly told
    `Busy`. It now waits for the signer to be free; the signer is unchanged.
  - G4-T2's `g4_t2_the_native_stack_does_not_grow_with_the_guest` overflowed its 64 KiB thread on
    aarch64-darwin in the same run, as it had on 2026-12-29 (run 52544872857): when it ran before
    any other test, that thread signed the shared fixture. The fixture is now built first; the VM
    is unchanged.

#### Fixed
- **A height could stall for good after a locked validator restarted** (G7 · S14, D29, found by the
  self-review). A validator kept its lock across a crash but not the prevotes that prove its block,
  so it refused the others' blocks and could not re-propose its own; with one validator silent, or
  two of four locked, no later round could decide. The block and its proof are now written to the
  consensus store before the vote that locks it (a new table, `valid`; existing stores gain it when
  opened). Safety was never at risk. The simulator now restarts honest validators.
- **One forged message could take a validator out of consensus** (G7 · S14, D30, found by the
  self-review). A vote or proposal naming a height two or more above the node's started a catch-up
  before its signature was checked, and a node votes on nothing while it catches up: up to 10 s
  for each, if the peer asked stays silent, and as often as the message was repeated. Such a
  message is now verified first, a forged one costs its author, and a catch-up starts only when
  `f + 1` validators are known to be ahead. An unsigned height of `u64::MAX` no longer stops a
  debug build.
- **One leader could halt the chain with a damaged copy of a valid block** (G7 · S14, D31, found by
  the self-review). A block's id does not cover its parent's certificate or its transactions'
  signatures, and a validator handed a copy with either damaged refused the block for good. A
  leader that did this to one validator, let two others lock on the block and fell silent left no
  quorum for anything. Such a copy now gives no verdict: it is dropped, its sender is penalised and
  not asked again, and another source is asked at once. It is no longer recorded as the leader's
  invalid proposal. New: `InvalidBlock::holds_for_every_copy`, `InvalidTx::holds_for_every_copy`.
- **One validator could fill every node's disk and memory** (G7 · S14, D32, found by the
  self-review), at the price of its own signatures. Each pair of votes it signed at any past slot
  was new evidence, written to disk for good and passed on by every node; now a node keeps and
  forwards at most 16 pieces against one validator (`EVIDENCE_CAP`), and refuses more before
  checking a signature (`Refusal::EnoughEvidence`). And each proposal it signed for a round far
  ahead had its block fetched, executed and held in memory; now a block is validated only when the
  node reaches its round, and a node remembers only the proposals its core keeps. New:
  `Pipeline::hold_evidence`, `Core::holds_proposal`, `Engine::known_proposals`. The simulated
  chain's pin (`sim_replay_v1.txt`) moved with the time a block is asked about.

#### Changed
- **Each store's page cache is capped** (G7 · S13, D27): 64 MiB for the ledger, 16 MiB for the
  consensus store, 8 MiB for the signer's log, where redb's default is 1 GiB for each. Under the
  default a node's memory followed its ledger's size for the first gigabyte. No result changes,
  only what is read from the file again.
- **A re-broadcast resends the current round, and precommits for a block** (G7 · S11, D22; the
  owner's decision, refined as built). Until now every round of the height was resent, so each
  failed round grew every later burst (G6 D42). Now a validator resends its votes and proposal of
  its current round, its `Commit` votes for a block (not `nil`) from earlier rounds of the height,
  and its `Commit` votes at the tip, as before. The precommits for a block are kept beyond the
  owner's wording: a decision is a quorum of precommits at any round, and without them a height
  could halt with one validator gone ahead and `f` silent. A kept proposal is still resent at a
  restart.
- **The mempool topic is judged** (G7 · S11, D23; the owner's decision). A validator forwards a
  transaction only when its pool admits it, and withholds every refusal. It penalises the
  envelope's author only for bytes that are no transaction (`Malformed`) and for a signature the
  transaction carries that does not verify (`InvalidSignature`: a witness, a slash's evidence, a
  change's quorum). The evidence is added beyond the owner's wording, because a forged slash is
  fee-exempt and outside the caps. `Engine::on_transaction` takes the author and returns a
  `Propagation`, not the pool's answer; `engine::transaction_offence` is public.
- **A follower's metrics are published, not asked of its task** (G7 · S11, D24; proposed, and
  accepted by the owner). The follower publishes the meter's report when it starts and after
  every catch-up, as it published its status; `FollowerClient::metrics` is no longer `async` and
  returns the last `Report`, not an `Option`, and a follower's `GET /metrics` no longer answers
  503. Before, a scrape waited for the follower's task, which waits on the network: a catch-up
  asking a validator killed without closing its connection waits out the 5 s request timeout,
  and the scrape could pass the HTTP client's 10 s. A validator's report is still asked of its
  driver, which waits only during a catch-up of its own (left open in D24).
- **The HTTP routes serve a follower as well as a validator** (G7 · S10): `http::serve` takes
  anything that is a `Service` (a validator's `Client` or a follower's `FollowerClient`);
  `Answer`'s body is bytes with a content type; reading a request stays bounded at 10 s and an
  answer is written within 120 s; a validator's status starts with `role validator`.
- **The node's configuration holds the role** (G7 · S10): `NodeConfig::role` (`Role::Validator`
  with the signer's socket, timeout and record, or `Role::Follower`) replaces `signer_socket`
  and `signer_timeout`.
- **`NodeConfig` in `hux-network` gains `validators`** (G7 · S10): the set a node holds validator
  records to; `None` holds none. `get_record` is unchanged for callers; inside, a lookup is by
  key, and a fetched record must be stored under the key sought.
- **`StateStore` gains a required method, `sizes`** (G7 · S9, D20): a store outside this
  repository must now say how many live resources and spent nullifiers it holds. `Validation`
  gains `time`.
- **The validator registration binds a `Transaction` key** (G7 · S1; ADR-0027 §6; open item 1).
  New fields `tx_suite` and `tx_key` follow `transport`. A malformed key, or one that is also a
  vote key, is refused by name. A chain spec refuses any key two validators register, whatever the
  role. The registration and chain-spec goldens and the S7 replay pin over real ledgers are
  re-pinned: only hashes moved, since the chain-spec id reaches the genesis state. G6's
  registration bytes are kept as a fixture that the new decoder refuses. The signing context is
  unchanged.
- **The ledger's stamp check is exact** (G7 · S2; ADR-0027 §5). `InvalidBlock::CausalRegression`
  now carries the `StampFault`, and refuses a skipped or repeated counter and another shard's
  entry, where it refused only a regression; a genesis stamp with another shard's entry is
  refused too. Two G3 tests now expect the named fault. Honest chains already stamped this way,
  so no replay pin moved. The engine proposes through `CausalStamp::successor_vclock`, and an
  exhausted counter is an engine error, not a panic.
- **Check 9 lets HUX fall** (G7 · S3; ADR-0027 §2). Every label still balances exactly, except
  HUX, which may fall by at least the fee, all of it burned. New refusals `Underpaid { fee,
  burned }` and `FeeOverflow`; HUX rising stays `Unbalanced`. At `gas_price` 0 nothing changes
  for a chain without HUX: every G3, G4 and G6 test and replay pin is unchanged. The STF test's
  exhaustive variant table counts 37. The fixtures' test label named `HUX` (`[0xA1; 32]`) is
  not the fee asset, and is documented so.
- **The ledger checks under an authority** (G7 · S4). `validate` is `validate_under` with
  `NoAuthority`, which convicts no one and admits no bond, so every chain made before G7 is
  unchanged: no replay pin or golden moved. The mempool validates under its ledger's authority.
  The STF test's exhaustive table counts 42 `InvalidTx` variants, the ledger's 20 `InvalidBlock`
  variants. The node test fixture's adversary and verdict ledgers open through
  `Chain::genesis_ledger`, under the set, as an engine's does.
- **A slash and a parameter change owe no fee; a change must be safe** (G7 · S5; the owner's two
  decisions, ADR-0027 amended). Check 9 exempts both, whatever the price; a slash still burns its
  whole bond. `InvalidBlock::BondBelowFee` is removed with the guarantee it gave, and one
  `tests/stake.rs` check now admits a bond below the largest fee and slashes it (justified by the
  decision). A parameters resource whose per-block limit is below the per-transaction limit, in
  any dimension, is refused (`ParametersUnsafe`). Chains without a parameters resource are
  unchanged: no replay pin or golden moved. The STF test's exhaustive table counts 51 `InvalidTx`
  variants; the ledger's still 20 `InvalidBlock` variants (`SecondParameters` in, `BondBelowFee`
  out). The kind-5 decoder bounds the signers on their bytes alone, which also bounds their count.
- **The mempool keeps no parameters of its own** (G7 · S5). `Mempool::new(caps)` and
  `Mempool::select(&ledger)`: admission, re-validation after a commit and selection each read
  `Ledger::parameters`, so a committed change is the pool's at once and a pool cannot judge under
  stale values. `selection_is_fifo_within_the_block_limits` now puts its tight limits on the
  ledger instead of the pool (the pool no longer has any); a new test fills a pool to governed
  block limits.
- **Slashes and parameter changes are held outside the mempool's caps and proposed first**
  (G7 · S6, D17; the owner's decision). Neither owes a fee, so a pool kept full of payments was
  the one way left to hold either off. A fee-exempt transaction is neither refused as `Full` nor
  counted towards the caps, and `Mempool::select` takes the exempt ones, in arrival order, before
  any other. Every other admission step applies, so at most one slash per validator and one
  change are pooled. `Refusal::Full` reports the capped transactions and bytes. **The fee is a
  floor, not a priority** (the owner's other decision): the pool stays first-in first-out.
- **The node's HTTP responder serves more than metrics** (G7 · S8, D19; the owner's decision,
  amending D11's "one read-only route"): `GET /status` and `POST /transactions` too, on loopback
  only. Submitting grants nothing gossip does not. `hux-node` gains tokio's `net`, `io-util` and
  `signal` features (the last brings `signal-hook-registry`), serde and hex. Nothing is added
  for the configuration: basic-toml, first chosen, was found unmaintained by `cargo deny`
  (RUSTSEC-2026-0374), and the owner chose a subset of our own instead.
- **A signer for another validator stops the engine** (G7 · S7, D18). `SignerError::WrongStore`
  from `sign` was counted as an unsigned vote; it is now an engine error, as `Backend` and
  `Corrupt` are, since it is a misconfiguration and not an absence. `Slot` and `SignRefusal`
  derive serde, to cross the socket; `hux-signer` depends on serde. The G6-T3 crash test's
  helpers moved, unchanged, into `hux-signer/tests/common/g6t3.rs`, shared with the process
  tests; the test itself is unchanged. The live harness's `start` takes any `VoteSigner`.
- **`Evidence` is an enum of kinds** (G7 · S2). The double-sign is `Evidence::DoubleSign` and
  encodes byte-for-byte as at G6 (its golden is unchanged). Evidence is deduplicated and stored by
  its slot, `(height, round, tag, offender)`.

### G6 — Q-BFT consensus, closed in CI 2026-12-29 (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398))
All five gate tests, both replay pins and the 5-minute adversarial soak green on `x86_64`,
`aarch64` and `arm64`; closed by the owner 2026-12-29.
Plan: [`docs/18-implementation-plan/08-g6-qbft-consensus.md`](docs/18-implementation-plan/08-g6-qbft-consensus.md).

#### Added
- **ADR-0026** (accepted 2026-12-21, as proposed):
  - Tendermint is v1's commit rule, mapped onto the frozen G2b phases, with no fast path. It
    amends ADR-0004: the 2-chain rule and the DAG mempool are not v1's.
  - The consensus core is our own pure state machine; spike S0 (against Malachite) is not run.
  - `ValidatorId` is `SHAKE-256` of the SLH-DSA identity key. Vote keys rotate in height-scheduled
    epochs pre-authorized by one identity-signed registration. It amends ADR-0014.
  - `hux-signer` holds the vote keys, persists before it signs, caps each key at 50,000
    signatures, and keeps the lock.
  - Slashing in v1 is evidence (`DoubleSign`) without stake; "conflicting commit" is removed.
  - The validator set is static; blocks are fetched by request; time is advisory.
  - First amendment (2026-12-21): a registration names its chain and epoch length, a chain spec
    refuses a vote key that appears twice, and vote keys are derived per chain, so a `nil` vote
    cannot replay between two chains on one network. Genesis commits the chain spec through a
    marker resource.
- **S1, identity and the validator set** (2026-12-21):
  - `hux-types`: `ValidatorId = SHAKE-256(identity_pk)[..32]`; `ValidatorRegistration`, signed
    by the SLH-DSA identity key; `ChainSpec`; `Evidence::DoubleSign`; `BlockId::NIL`; the hash
    domain `huxplex:chain-spec:v1`. Golden vectors for each.
  - A new crate, `hux-consensus`, pure by construction: the verified `ValidatorSet` (key per
    epoch, quorum `⌊2n/3⌋ + 1`, round-robin leader) and vote, certificate and evidence
    verification with a named refusal for each rule.
  - `hux-state`: `GenesisConfig::chain_spec` and the chain-spec marker. A genesis without one
    is unchanged, and so are the G3 and G4 pins.
- **S2, the signer** (2026-12-21):
  - `hux-crypto`: `derive_mldsa_seed_at`, deriving vote keys per chain at
    `m/44'/931931'/1'/{c}'/{e}'`. Account 0 is the original path, byte for byte.
  - A new crate, `hux-signer`: a guard that never signs two blocks at one
    `(height, round, phase)`, answering in plan D21's order. It runs on its own redb log, and
    each signature is stored durably before it is returned. Each key signs at most 50,000
    times, and a key is retired once signing moves past its epoch. `hux-signer` and
    `hux-consensus` may not depend on each other.
  - G6-T3's signer half: a SIGKILL loop at random instants, with no equivocation and no lost
    acknowledgement across 450 kills locally.
- **S3, the core** (2026-12-26):
  - Plan D22 records how the core holds Algorithm 1: one core per height, the lock derived from
    the validator's own signed votes, a bound on messages from future rounds, and the round skip
    in the form that bound allows.
  - `hux-consensus`: `verify_proposal`, which checks the leader and the proof-of-lock, each
    refusal named; and `Core`, Tendermint's Algorithm 1 for one height as a pure state machine,
    each transition naming its line. Double signs become `Evidence::DoubleSign`, reported once
    per slot.
  - The core's rule loop has an asserted bound on its passes, so a broken rule panics by name
    instead of looping.
- **S4, the simulator** (2026-12-26):
  - Plan D23 records how the simulator is built without a ledger, what it checks after every
    event, and how D20's replay pin is split between S4 and S7.
  - `hux-consensus` tests: a deterministic simulator running real cores, keys, verification and
    certificates over a seeded network in virtual time, with Byzantine nodes running D15's seven
    strategies and two more (an amnesia attack and a nil voter). It covers G6-T1 and G6-T2 in
    simulation, with about 4,800 runs per CI run. It checks agreement, validity, no honest double
    sign, no honest vote for a refused block, round synchronisation and liveness after GST.
  - A 64-height simulated chain is pinned by each height's round, block, signers and time.
  - The simulator found that the core answered a repeated conflict with an empty success; it now
    says `Ignored::ReportedConflict`.
  - ML-DSA (libcrux) is optimised in dev and test builds, as SLH-DSA already was; release builds
    are unchanged.
- **S5, messages and the network** (2026-12-26):
  - Plan D24 records the wire layouts, the consensus topic, where each D10 step runs, and where
    catch-up's checks live.
  - `hux-types`: `ProposalEnvelope`, `ConsensusMessage`, `BlockRequest` and `BlockResponse`,
    with golden vectors and fuzz targets.
  - `hux-consensus`: the D10 message pipeline, each refusal named (G6-T4 in the pipeline), and
    the checks catch-up applies to a batch of committed blocks.
  - `hux-network`: the `huxplex/consensus` gossip topic; the block protocol
    (`/huxplex/{network}/block/1.0.0`, libp2p request-response); catch-up through
    `GetCommitted`, tested with a node 100 heights behind; a penalty for a bad block response.
  - G4-T5 asserts its speedup in release only (its gate script); the debug run reports it.
  - Two leftover debug prints in `hux-network`'s node are removed.
- **S6, the mempool** (2026-12-26):
  - Plan D25 records how the mempool admits, orders and evicts.
  - A new crate, `hux-node`, at the top of the layering, starts with the v1 mempool. It admits a
    transaction that is valid against the tip and claims nothing a pooled one already claims
    (first seen wins). It holds at most 8,192 transactions or 64 MiB, offers transactions first
    in, first out within the block limits, and re-checks every pooled transaction after each
    commit, evicting one whose input the block spent.
- **S7, the node** (2026-12-26):
  - Plan D26 records how the node joins its parts, starts, recovers and catches up.
  - `hux-node` gains the consensus store (the last decision, own proposals, evidence; a decision
    is written before the ledger applies it), the engine (the core, ledger, signer, mempool and
    message pipeline joined without I/O, on a clock it is given) and the driver over the network.
  - Block 1 carries a genesis certificate: each validator signs a `Commit` for genesis at height
    0, and a quorum of those certifies it, so every block follows one rule.
  - One validator alone, and four over real QUIC, produce and finalize blocks with transactions;
    four finalize 100 heights; a restarted node resumes at its tip and rejoins. A 64-height chain
    over real ledgers is pinned by its block ids and state roots (D20).
- **S8, the live gate tests** (2026-12-26):
  - Plan D27 records how D16's live tests are built; G6-T1 to G6-T4 run against real
    validators on localhost QUIC (`hux-node/tests/gate.rs`). G6-T1's adversary holds one
    validator's vote keys with no signer, behind two network identities confined to two halves
    of the honest nodes; G6-T2 partitions 2 | 2 and heals; G6-T3 crashes a leader after it signs
    its proposal and restarts it from its files; G6-T4 injects five kinds of forged vote.
  - Three faults the live tests found, each fixed with its own plan row and test:
    - **D28** (`hux-network`): a validator restarted while its peers still held its dead QUIC
      connection was never told their GossipSub subscriptions, so nothing it published reached
      them. A late second connection now replaces the first, and a surviving younger connection
      is closed when the oldest goes.
    - **D29** (`hux-node`): a catch-up that brought nothing (a Byzantine or unreachable peer) was
      never retried. While `f + 1` validators are ahead it is now retried every interval, with
      each candidate peer in turn.
    - **D30** (`hux-consensus`, chosen by the owner): a voter's first conflicting vote is now
      counted for the block it names, and a leader's second proposal kept for the decision, so a
      two-faced validator cannot leave honest nodes unable to see a quorum another honest node
      decided with. Safe by quorum intersection; at most two messages per voter and slot.
  - The validator's status counts refusals by kind and names its last proposal; `Validator`
    gains `abort` (a crash in-process) and `peer_state`.
- **S9, what post-quantum signatures cost** (2026-12-26):
  - Plan D31 (the three choices taken by the owner, as recommended) records how G6-T5 is
    measured and checked.
  - `hux-node`: `metrics` — a `Meter` with per-height cost records (the last 1,024 heights)
    and an OpenMetrics text renderer of our own, with no new dependency. Bytes come as all bytes
    with ML-DSA signatures and public keys as two series beside them, raw bytes only:
    - per committed block: witnesses, the parent certificate, and owner keys in outputs;
    - per height, consensus gossip received and published apart: the envelope's signature and
      key, and the signatures inside the message.
  - Verification is timed where it is spent, with a count beside each site: `envelope`,
    `vote`, `certificate` and `witness`. Each height's wall time is reported against it.
    `Validator::metrics` gives the text and the records.
  - `hux-network`: a delivered gossip message carries the time its envelope's signature check
    took (`NodeEvent::Gossip::verified_in`).
  - `hux-state`: `Validation` reports the witness verifications of a block check and their CPU
    time, and `Ledger::apply_block_on` reports those of an apply, which checks the block again.
  - **G6-T5** (`hux-node/tests/gate.rs`): four validators with transactions and an observing
    peer.
    - Each validator's per-height block figures sum to a recount over the blocks in its own
      ledger.
    - Its published traffic equals what the observer recounts, with its own decoding, of the
      messages that validator authored.
    - The gate prints each validator's table and OpenMetrics text.
  - Deterministic tests beside it recount every decided block and every check of it (including
    recovery and catch-up), and every signature in each kind of consensus message; a validator
    alone, whose every publish is refused, counts nothing as published.
- **S10, the gate suite, the soak and the core's fuzz target** (2026-12-26):
  - Plan D32 (both choices taken by the owner, as recommended) records what the soak rotates
    through and what fuzzes the core.
  - **`scripts/g6-gate.sh`** runs every G6 gate on its own: each gate's simulated half and its
    live half (the live halves repeated), the two D20 replay pins, and the soak. The number of
    tests each row runs is held to the source in both directions, so a renamed or a new gate test
    fails the script rather than going unrun. CI runs it on the three architectures, with a
    5-minute soak.
  - **The soak** (`hux-node/tests/soak.rs`, D18): three honest validators on disk and one
    adversary that changes strategy every minute: two-faced, silent, stale replayer, `nil`
    voter. Each minute one honest validator is cut off and healed, and another crashes and
    restarts from its files; short key epochs make every validator rotate its vote key many
    times.
    - Checked: agreement on every tip and every stopped ledger; the chain moving after each
      restart; evidence only against the adversary; no transaction twice.
    - Each minute, the adversary must have played its strategy, and only it, at least once per
      four heights. The first runs showed why: an adversary that had lost touch with the honest
      nodes left every other check green.
  - **The `consensus_sim` fuzz target**: the simulator's random choices (delays, drops,
    duplicates, verdict timing, the Byzantine node's moves) come from the fuzzer's bytes, and
    the input also picks the strategy and the network. The simulator's invariants are the
    oracle. Ten seeds, one per strategy and one honest, each deciding both heights; the canary
    proves it. `hux-consensus`'s simulator gains `Config::choices`.
  - The fuzz job now fuzzes 19 targets: 15 decoders and 4 oracles.
  - Found by the soak, fixed with its own plan row and test:
    - **D33** (`hux-network`, `hux-node`): a stopped or crashed validator's network node kept
      running while any task the validator had spawned still held a handle to it (a block fetch
      waits up to 30 s). Restarted on its key meanwhile, the validator shared its identity with
      that old node, and its peers sent part of its traffic there: a stalled chain with every
      connection up. `NodeHandle::shutdown` now stops a node whatever handles remain, and
      returns once its swarm is gone. `Validator::abort` and `Validator::stop` await it.
- **S11, the specs as built, and what the 1-hour soak found** (2026-12-27):
  - **The consensus spec, 04, is rewritten from the code** (🟢): identity, keys and epochs, the
    messages, the verification pipeline, the core, timing, the signer, the node, the slashing
    table corrected, parameters, and what v1 does not build. Specs 01, 02, 05 and 06 and the
    completion docs say what G6 built. Spec 06 ticks nothing until G6 closes in CI; it will
    then tick two boxes and leave two half-met.
  - Not done: Malachite's Quint specification and the Tendermint TLA+ specification have not
    been read against the core. Spec 04 says so.
  - **D34** (`hux-node`): invalid proposals are recorded locally, as ADR-0026 promised. Each
    validator keeps the leader's signed `PrePrepare`, the block's header and the reason, once
    per `(height, round)`, in a new consensus-store table. They are exported by
    `Validator::invalid_proposals` and never gossiped. The header is kept, not the body: a
    16 MiB body would let a Byzantine leader fill every honest disk (the owner accepted this).
  - Found by the 1-hour soak, each fixed with its own test:
    - **D35** (`hux-network`): a validator that crashed while holding two connections to a peer,
      as a simultaneous dial leaves it, was refused by that peer's per-peer limit until both dead
      connections timed out; D28's replacement never ran, because a refused connection is never
      established. A refusal at a peer held full by connections older than 5 s now starts over
      with that peer.
    - **D36** (`hux-node`, `hux-network`): a catch-up waited 30 s on each request, and a silent
      Byzantine relay held a validator that was behind for that long, voting on nothing. Each
      request now waits at most `Timeouts::catch_up_request` (10 s on the devnet), and a
      timeout penalises no one.
    - The soak's adversary stopped attacking while its sync peer was down: its sync blocked its
      event loop. The sync now runs beside it.
  - `NodeHandle::peer_report` and `Validator::peer_report`: a peer's connection ages and
    GossipSub's view of it (score, subscriptions, mesh). The soak's stall report prints them.
  - The 1-hour soak then passed: 60 cycles, 5,457 heights over 38 epochs, 10,006 pieces of
    evidence, all naming the adversary.
  - Found by the CI matrix, which runs the five live gate tests at once on three or four
    cores (reproduced locally beside a CPU load):
    - **D37** (`hux-node`): G6-T3 stayed at height 0 on every runner. The next leader had missed
      a proposal while holding a quorum of `Commit` votes for its block; the core decides only
      on a proposal, and the others waited for the leader in silence. Such a quorum, held a
      re-broadcast and a catch-up interval without a decision, now starts a catch-up from the
      voters' own transport peers. A quorum cannot be faked by a Byzantine minority, and a
      catch-up applies only certified blocks. Amended after the first CI run with it: the wait
      gained the re-broadcast interval, relays are no longer asked, and the next catch-up, by
      either rule, rests a whole interval from the end of the last, so a peer that never answers
      cannot keep a node stopped.
    - **D42** (build): the closing commit's x86_64 run stalled G6-T4 with every connection up.
      libcrux's Keccak is generic, so it is compiled unoptimised in `hux-crypto` even in a
      test build that optimises `libcrux-sha3`, and GossipSub hashes every received envelope
      with it for its message id. On a slower runner the swarms fell behind until GossipSub
      dropped tens of thousands of messages, own votes included, and the cluster held at one
      height with no timer pending. Test builds now optimise `hux-crypto`
      (`[profile.dev.package.hux-crypto] opt-level = 3`); release is unaffected. Reproduced
      beside 20 and 30 CPU burners (every run failed); with the change, 5 of 5 green. Found
      beside it: re-broadcast resends every round of the height, which amplifies an overload
      (a follow-up).
    - **D41** (`hux-consensus`, `hux-node`): the x86_64 run of G6-T4 stalled at height 2, a
      validator holding two prevotes and no timeout to wait for. The vote keeper replaces a
      voter's future-round messages when its higher future round arrives, and re-broadcasts,
      which resend every round of the height in order, make that common for a node a round or two
      behind; the pipeline still remembered what was replaced and refused every copy as a
      duplicate once its round came. The core now reports what the keeper lets go
      (`Output::Dropped`) and the engine forgets it, as D38 does for what is never kept. G6-T4's
      height wait now reports every validator's round, through a formatter shared with the
      soak's stall report (`live::brief`).
    - **D40** (`hux-network`, `hux-node`; option C, chosen by the owner): after D39 the soak
      still stalled under load in the stale replayer's cycle. Every honest validator forwarded
      the adversary's replays, each a valid envelope it had signed around an old message, to
      every other, and GossipSub, which queues a peer's own publishes behind its forwards,
      dropped honest votes that waited 5 s. `hux-network` now holds messages on a judged topic
      unforwarded until the application answers (`NodeConfig::judged_topics`,
      `NodeHandle::propagate`); the validator judges the consensus topic, forwarding what its
      engine accepts as new and a copy only when the validator that signed it re-sends it.
    - **D39** (`hux-network`, `hux-node`): the macOS soak stalled at its cycle with an adversary
      that never votes, where every round needs all three honest validators. A trace showed
      why: a block body was fetched from one source after another, each for the block
      protocol's 30 s, so a source that was cut off or had restarted held the body back for
      many rounds while another source held it, and each late body cost a round, judged after
      the propose timeout. Every re-broadcast added a request to the same silent peer until its
      connection refused more. `sync::fetch_block` now asks every source at once, each request
      bounded by the new `Timeouts::fetch_request`, and takes the first body that matches; the
      engine runs one fetch per block at a time and adds as sources the validators whose vote
      named the block, who judged it and so held its body.
    - **D38** (`hux-consensus`, `hux-node`): found while diagnosing the macOS soak's stall. A
      voter's vote at a round the node was about to reach could arrive after its vote at a
      higher round; the vote keeper dropped it, as its bound drops a voter's lower future
      rounds, while the pipeline remembered it, refusing every re-broadcast as a duplicate. A
      message the node does not keep, dropped as stale or by a full buffer, is now forgotten by
      the pipeline, so a later copy is checked and counted.
    - **Stall diagnostics** (`hux-consensus`, `hux-node`): `Status` also reports the core's
      step, lock and valid value, its own votes at the round, the round's proposal and its
      verdict, the bodies awaited, the prevotes and precommits held by voter, and each pending
      timeout with when it is due; the soak's stall report prints them. They located D39 and
      D40.
    - **Catch-up diagnostics** (`hux-node`): `Status` reports catch-ups started and those that
      moved nothing, whether one is running, and whether an undecided quorum is held; the soak's
      stall report and the gate tests' failures print them. G6-T4's wait for a new height fails
      after a minute with the node's status instead of hanging (the CI matrix waited 15 minutes
      there once).
    - **The meter** (`hux-node`, D31): a validator's own vote, accepted by the network only after
      the validator had moved on, was counted at its current height when it kept no record for
      the vote's own (the genesis vote). G6-T5's observer counts it at the height it names, and
      the two disagreed. A published message is now counted at the height it names, unless
      that is past the next.
    - **S9's lone-validator test** (`hux-node`): it waited for height 5 and then read the
      metrics, but its payment's block fell anywhere from height 2 to 13 (locally), so the read
      could come before the payment's witness was checked; it failed on the closing commit's
      x86_64 re-run. It now waits from the height the payment was admitted at, as S7's test does.
  - CI: the macOS test job is pinned to `macos-15` (arm64). GitHub's `macos-latest` pool
    (`macos-26-arm64`) refused the job four times for capacity on 2026-12-27, each after a
    15-minute queue. The matrix still covers `x86_64`, `aarch64` and `arm64` Darwin; the pin is
    to be lifted once that pool takes jobs again.
- **G6 closed** (2026-12-29, the owner's decision), green on the three-architecture matrix in
  run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398) at `ef1e999`: 719 passed, 0
  failed, 64 ignored on each architecture, and the G3, G4 and G6 gate suites OK on each. Spec 06
  ticks two boxes, the three-phase commit and the round-robin leader: 13 of 21. Recorded as
  still open: the Quint and TLA+ read, the causal frontier of HRM spec §8 (assigned to G6, not
  built there), and the two open items G6 was to settle.

### G4 — HuxVM execution, closed in CI 2026-12-18 (run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305))
All five gate tests green on `x86_64`, `aarch64` and `arm64`; the gas schedule V1 frozen by the
owner 2026-12-18.
Plan: [`docs/18-implementation-plan/07-g4-huxvm-execution.md`](docs/18-implementation-plan/07-g4-huxvm-execution.md).

#### Added
- **ADR-0025** (accepted 2026-12-17; the engine was chosen by spike S0):
  - Program logic is in v1, with sequential semantics.
  - Blocks are validated in parallel, exactly: inputs are resolved by commitment, then signatures
    and programs are computed in parallel as a memo of pure functions, then applied in block
    order. No Block-STM or TCHAO is needed for HRM v1.
  - The engine is an RV64IM interpreter we own (A2), chosen by spike S0 over Wasm on
    `wasmi =2.0.6` (A1). Program validity is decided by our own allowlist, the loader's decoder.
  - Gas and stack depth are defined by us, charged per basic block on entry, not by engine fuel.
  - Programs are deployed as resources, named by their commitment, and run when a resource under
    them is consumed, seeing only the transaction.
  - Verify, don't recompute: no inference in consensus, and `LogicProof` kind 3 and a verifier
    host namespace are reserved for proof-verified logic later.
- **The G4 plan**: spike S0, decisions D6–D18, tasks S1–S11, gate tests G4-T1 to G4-T5.
- **Spike S0's report** ([`07a-g4-vm-spike.md`](docs/18-implementation-plan/07a-g4-vm-spike.md)):
  both candidates passed the must-haves (no fuzz crash in 1 h per target; identical digests on
  `aarch64` and `x86_64`; worst time per gas within 10× of the median). A2 scored 4.70 of 5 and
  A1 2.80, mostly on security: 867 lines and no `unsafe` against ~95,700 and 504. The code is on
  `g4/spike-vm` at tag `spike/g4-s0`.

- **G4 · S1, domains and reservations**: the hash domain `huxplex:program-hash:v1`, for what a
  program hashes, kept apart from every ledger value; `CODE_LOGIC_V1 = H(builtin-logic, "code")`,
  the `logic_ref` of code resources, still refused as an output's logic until S6; `LogicProof`
  kind 3 named as reserved for proof-verified logic and refused in every shape. The hash-domain
  registry is pinned whole, so a domain can only be appended.
- **G4 · S2, the `hux-vm` crate and `validate_program`**: the RV64IM decoder, an allowlist that
  refuses everything else by class (compressed, atomic, floating point, vector, fence, CSR
  including the clock, ebreak, privileged, custom, and other extensions' functions); the
  `HXRV` v1 container with its fixed address map; and `validate_program`, one linear pass with
  12 named refusal rules in a fixed order. `hux-vm` sits between `hux-types` and `hux-state` in
  the layering.
- **G4 · S3, gas, stack and the oracle**: `GasSchedule::V1`, the shape with provisional prices
  that S5 calibrates; the loader's block-suffix costs, so a block is charged whole on entry (the
  boundary rule); `Outcome` and `Trap`; `exit`, the first host function; and the reference
  interpreter. It has its own decoder and semantics written from the ISA manual, and passes all
  66 riscv-tests rv64ui and rv64um tests that the profile admits. The vectors are built
  reproducibly by `crates/hux-vm/tests/conformance/build.sh` and committed; CI does not build
  them. Each also checks the test assembler, word for word, against LLVM's encodings.
- **G4 · S4, the interpreter and the `Vm` trait**: `engine::Interpreter` and `engine::Loaded`, a
  flat loop over decoded instructions that charges one comparison per block and never recurses,
  with its own memory module. It equals the reference on outcome and gas over a random corpus,
  at each run's exact gas threshold, and passes the 66 riscv-tests vectors. G4-T2's hostile
  programs end deterministically. A 61,000-deep guest recursion runs to `StackExhausted` on a
  64 KiB host thread. Measured at 0.9–2.7 ns per gas in release on `aarch64`.
- **G4 · S5, the host interface v1 and the calibrated schedule**:
  - The functions: `input_index`, `count`, `len`, `read`, `hash` and `verify_witness`, beside
    `exit`. They give typed access to the transaction being validated: its inputs and outputs
    field by field, this input's arguments, and the transaction id. Ids `0x100`–`0x1FF` stay
    reserved, and every other id traps before any charge.
  - Each call is charged first, then checked in a fixed order. Four new traps name what was
    wrong: `unknown-object`, `no-such-item`, `unknown-field` and `read-out-of-range`.
  - `verify_witness` checks an ML-DSA-44 witness under a key the program supplies. A key or
    witness index that is not valid returns 0 and never traps. A successful verification is
    reported in the new `Execution`, beside the outcome.
  - `Vm::run` now takes the transaction view, `TxView`.
  - Calibration: `GasSchedule::V1` now holds prices measured in release on `aarch64`
    (`tests/calibrate.rs`). Branches and jumps cost 3: each enters a block, which a cost of 1
    underpriced by 2.9×. Byte costs are charged per 32-byte chunk. `hash` has a fixed cost of its
    own. An ML-DSA-44 verification costs 16,000. Under V1, every workload measured costs at most
    1.53 ns per gas: the worst case is straight-line code itself, and the median is 0.89 ns.
  - V1 is frozen when G4 closes, after the calibration has run on the CI matrix. ADR-0025 is
    amended to record the schedule's shape.
- **G4 · S6, code resources**:
  - A transaction deploys a HuxVM program by creating its code resource, in one canonical form.
    The program's id is the resource's commitment, and `deployed_program` finds a program by that
    id, through the same lookup as any live resource. Stores, snapshots and `state_root` are
    unchanged, and a snapshot with programs restores and runs them, on both stores.
  - New refusals: `NonCanonicalCode`; `InvalidProgram`, which carries the `validate_program`
    refusal; and `CodeNotSpendable`, whatever the proof. Redeploying a live program is
    `OutputNotFresh`.
  - Deployment is charged per byte through the weight's `bytes` dimension.
  - Every new resource must now encode within `MAX_RESOURCE_LEN` (`OutputTooLarge`). That is the
    bound every store reads resources back under, and the largest programs would have exceeded it.
  - Creating resources under a program comes with S7, together with spending them.
- **G4 · S7, program logic in the STF**:
  - A resource may be controlled by a program. It names the program's id as its `logic_ref`, and
    may be created only while that program is live (`OutputProgramUnavailable`). It is consumed by
    a program proof, whose bytes are the program's arguments, when the program, run once for that
    input, exits with 1.
  - New refusals:
    - `ProofKindMismatch` and `ProgramNotDeployed` when the input is read;
    - `ProgramRejected { code }`, `ProgramTrapped { trap }`, `OutOfGas` and `StackExhausted` when
      the programs run;
    - `GasMismatch` when the gas they consumed is not the gas declared.
  - The declared `wasm_gas` is the budget the transaction's programs share, in input order, and
    must equal what they consume. A transaction whose program runs out of gas is invalid, and so
    is a block that includes it; nothing is charged.
  - A witness a program verifies successfully counts as used. The every-witness-used check
    therefore runs after the programs.
  - Devnet gas limits: 1,000,000 per transaction and 10,000,000 per block. At S5's worst
    measured case these are about 1.5 ms and 15 ms of execution on the reference machine.
  - `builder::build` builds any mix of signature and program inputs, and finds the exact gas by a
    dry run. It reports a program whose gas never settles rather than looping.
  - `stf::run_programs` runs a transaction's programs as a pure function of the transaction,
    its inputs and the programs: the unit S8 runs in parallel.
  - `hux_vm::host::TxView::for_input` lets a transaction with many program inputs encode and
    hash its body once, rather than once per input.
  - G3-T1 and G3-T3 also run with resources that programs control, and `g3-gate.sh` counts them.
- **G4 · S8, parallel validation** (D1, D18), in `hux_state::parallel`:
  - `Ledger::check_block` and `Ledger::propose` validate a block in three phases:
    - *resolve*, sequential: every input and program is read from the block's own creations or
      the base state;
    - *compute*, on all workers: each transaction's signatures are verified and its programs
      run, as a memo of pure functions placed by position;
    - *apply*, sequential: the STF in block order, reading the memo.
  - The verdict is exactly the sequential one. `Ledger::check_block_sequential` is kept as the
    oracle.
  - The worker count is the machine's available parallelism, capped by
    `Ledger::set_max_workers`, and is not consensus.
  - `Ledger::check_block_on` reports the workers used and how many checks Apply had to compute
    itself, which is 0 when the memo is complete.
  - Nothing is computed for a transaction whose declared weight is wrong or over the
    per-transaction limits, so wasted work stays within the limits.
  - `propose` runs the parallel phase only on transactions within the block limits, and
    applies an oversized batch sequentially, so a proposer's work is bounded too.
  - G4-T4: 48 seeded blocks, valid and faulty, each at 1, 2, 4 and 8 workers and at available
    parallelism, 15 rounds, always equal to the oracle.
  - G4-T5: on a block at the weight limits (2,316 ML-DSA transfers, a tenth of them spends under
    a program), parallel validation is 1.4× faster than sequential on a 10-core `aarch64`
    machine in release. Apply bounds the speedup: it takes 83 of the 108 ms, most of it in
    sparse Merkle set updates.
  - `stf::validate_with` and `PendingState::apply_with` take a memo; `validate` and `apply` are
    them without one.
  - Mutation-checked: 11 mutants, all caught, among them the two the plan names, a memo keyed
    without the witness index and one written in completion order.
- **G4 · S9, determinism and the example programs** (D14; ADR-0025 D5):
  - **Five example programs**, written in the tests' assembler on the host interface v1 and
    shared by `hux-vm` and `hux-state`:
    - a hash lock;
    - two of three keys;
    - a covenant on outputs (value under it may move and grow, never leave);
    - always-reject (a burn);
    - a capped delegate: the owner is unrestricted, and a delegate key may move at most N of
      one label per transaction, however the spend is split across inputs.

    Keys are stored as hashes and supplied in the arguments. Every refusal has its own exit
    code, and each example's cases go through the ledger, accepted and refused for the
    intended reason, quantities past 64 bits included.
  - **A Rust-built hash lock on the interface v1** (`hux-vm/tests/vectors/rust/`), built on
    the pinned stable toolchain by `build.sh`. The build is reproducible, CI never runs it
    (D16), and the 516-byte result is a test vector in the corpus.
  - **G4-T1**, pinned four ways, all of them identical on `aarch64` and `x86_64` locally (S10
    compares them in CI on the three-architecture matrix):
    - the hand-written corpus × two views × two budgets (`golden_v1.txt`);
    - a digest over 1,000 random programs that call the host functions with random arguments,
      a quarter of them corrupted, which reach every outcome, every trap and refusals;
    - every example case's verdict, gas, `state_root` and per-input run
      (`examples_golden_v1.txt`);
    - a chain of four blocks after genesis, with deployments and program spends, replayed on a
      fresh node to a pinned root and tip.
- **G4 · S9a, batched state updates**: a block's commitment and nullifier changes reach each
  sparse Merkle set as one batch (`SparseMerkleSet::apply_batch`), in one walk down the union of
  their paths, each node loaded, checked and rehashed once. The trees and roots are exactly those
  of one-at-a-time updates: every pinned root is unchanged, and property tests compare the two on
  random sets. On the reference machine the tree work in G4-T5's block falls from 39 ms to
  5.5 ms, and the speedup rises from 1.4× to 1.56× (parallel 107 → 76 ms). Apply's own
  validation, 45 ms on one thread, now bounds it.
- **G4 · S10, the gate suite, fuzzing and the calibration on the matrix** (green on the matrix,
  run [50245154869](https://github.com/ArunBabu98/huxplex/actions/runs/50245154869)):
  - `scripts/g4-gate.sh`: G4-T1…T5 by name across `hux-vm` and `hux-state`, counts held to the
    source; G4-T4 three times; G4-T5 in release; then the calibration in release, every price
    compared to V1's, one above it failing. CI runs it on each of the three runners.
  - Three fuzz targets, each with a canary proving it reaches its comparison: `vm_validate` (the
    deploy path: canonical containers, block charges equal to the reference's walk),
    `vm_execute` (the interpreter against the reference, at the budget and one unit short of an
    exit) and `parallel_block` (parallel validation and proposals against sequential, on blocks
    assembled from G4-T4's transactions). `scripts/fuzz.sh` holds them in a second table.
  - Locally, 10 minutes per target found nothing; on CI the fuzz job runs each for 60 s.
  - On the matrix, G4-T1…T5 green on all three runners, G4-T1's pins identical on each;
    G4-T5 1.07× (`x86_64`), 1.57× (`aarch64` Linux), 1.29× (macOS) with the new V1.
- **G4 · S11, the specs**: a new normative
  [HuxVM spec](docs/15-specifications/08-huxvm.md), written from the code. It covers:
  - the instruction set, and what is refused, by name;
  - the `HXRV` v1 container and its framing rules;
  - validity, and the machine;
  - the boundary rule that defines gas, and the schedule V1 with the measurement behind each
    price;
  - the host interface v1 and its reserved ids;
  - outcomes and trap names, how determinism is held, the Rust build flags, and the example
    programs.

  The HRM spec now lists the thirteen ordered checks and documents program logic and parallel
  validation as built. The data model defines `wasm_gas` as program gas. The v1 scope answers
  whether HuxVM is in v1 (it is), and the execution-engine page carries a banner saying what G4
  built instead of its design.

- **G4 · S10a, program memory reused across runs** (ADR-0025, fifth amendment), in
  `hux_vm::engine`:
  - The interpreter takes each run's memory from a process-wide pool of arenas. Each arena is
    two buffers with capacity for 1 MiB, written in full once when created so their pages are
    resident, and never freed.
  - A run copies its data and zeroes exactly its declared bss and stack. Dropping its memory
    returns the arena, however the run ended.
  - `engine::arenas_created` counts arenas, as a diagnostic.
  - `tests/arena.rs` dirties every byte an arena holds, then checks on one, 2, 4 and 8 threads
    that later runs see only their own data and zeroes. It also checks that sequential runs
    reuse one arena, and that the pool never holds more arenas than there were runs at once.
    Three mutants (stale stack, stale bss, an arena not returned) are each caught.

#### Changed
- **The calibration prices memory warm** (G4 · S10a): the per-KiB price covers zeroing and
  first touch on a reused arena. Creating an arena, fresh pages faulted in once per concurrent
  worker, is reported apart and not priced. V1 is unchanged until the matrix has measured the
  pooled path.
- **V1's price per KiB of memory 143 → 8** (ADR-0025, fifth amendment; G4 · S10a). The worst
  warm measurement on any machine was 6.77 anchors a KiB (M4); add 10 % and round up. A 64 KiB
  stack costs 512 gas to instantiate, not 9,152.
  - Every gas pin is re-blessed; state roots are unchanged.
  - The gas limits' rationale now uses 4.2 ns per gas: a CI `x86_64` runner measured 4.17.
- **`hash`'s fixed price 76 → 121 and `verify_witness`'s per-chunk price 41 → 45** (ADR-0025,
  sixth amendment; G4 · S10a). A faster CPU in CI's `x86_64` pool (1.83 ns per anchor) measured
  109.4 and 40.1 anchors; the fourth amendment's rule raises both. Every gas pin is re-blessed;
  no outcome and no state root moves. The calibration prints each runner's CPU model.
- **G4 closed; V1 frozen** (2026-12-18, the owner's decision). `scripts/g4-gate.sh` sets
  `V1_FROZEN=yes`, so the calibration now reports any price above V1's as a finding and does not
  fail CI. A different price is a new schedule and a protocol version change.
- **After V1's freeze, a price above it in CI is a finding, not a failure** (ADR-0025, seventh
  amendment; the owner's decision). `scripts/g4-gate.sh` gains the switch `V1_FROZEN`. While it
  is `no`, the calibration runs strictly, as before. Once it is `yes`, which happens when G4
  closes, an exceeded price is printed, raised as a GitHub warning naming the price, the
  architecture and the CPU, and listed as a `finding` in the gate's summary. Any other failure of
  the calibration still fails the step.
- **V1 raised to cover the CI matrix** (ADR-0025, fourth amendment; G4 · S10): every price is
  now at least the worst measured on any machine plus 10 %, rounded up.
  - Control 3 → 4.
  - `hash` 70 → 76, plus 16 → 18 a chunk.
  - `verify_witness` 16,000 → 30,576, plus 30 → 41 a chunk of body. ML-DSA verification is twice
    as dear, relative to the interpreter, on `aarch64` Linux.
  - Instantiation 70 → 106, plus 1 → 2 a byte and 8 → 143 a KiB. Linux page faults on fresh
    memory.

  Every gas pin re-blessed; state roots unchanged.
- **`hux-state`'s test `TempDir`** uses the system's temporary directory when cargo sets no
  per-target scratch space, so the fuzz crate can compile the test fixtures (G4 · S10).
- **`PendingState::roots` and `state_root` take `&mut self` and return a `Result`** (G4 · S9a):
  the trees catch up with the block's recorded changes when a root is asked for, which reads the
  store. A tree out of step with the live-resource or nullifier tables is reported as corrupt
  there, rather than inside the transaction that exposed it; the block is refused either way.
- **Three G3 refusals are replaced** (G4 · S7). Under program logic, every `logic_ref` other than
  the two builtins names a program:
  - `ProgramLogicUnavailable` becomes `ProofKindMismatch`;
  - an input's `UnknownLogic` becomes `ProofKindMismatch` under a signature proof, and
    `ProgramNotDeployed` under a program proof;
  - `OutputLogicUnavailable` becomes `OutputProgramUnavailable`.

  The checks are otherwise unchanged. G3's case for each now expects its successor.
- **The every-witness-used check moves after the programs** (G4 D11): check 7 is now check 13.
  A transaction with an unused witness and a later fault now reports the later fault.
- **`builder::seal_weight` keeps a declared `wasm_gas`** rather than resetting it to 0. Every
  earlier caller passed 0.
- **The STF reads each input's resource before its proof's kind** (G4 · S6). A code resource is
  refused as `CodeNotSpendable` whatever its proof. A program proof on an input that fails an
  earlier input check (not live, wrong nullifier, spent) now reports that fault rather than
  `ProgramLogicUnavailable`. Valid transactions are unaffected, and the G3 replay root is
  unchanged.
- **ADR-0025, third amendment of 2026-12-17**: the gas schedule's shape follows its calibration.
  Branches, `jal` and `jalr` form a cost class of their own. Byte costs are charged per started
  32-byte chunk. `hash` has a fixed cost. D7's prices for loads, stores, multiplies and divides
  are kept as floors. V1 is frozen when G4 closes, not at S5.
- **`hux-vm` depends on `hux-crypto` directly**, for `hash` and `verify_witness`. The layering is
  unchanged: both crates already sit below it.
- **ADR-0025, second amendment of 2026-12-17**: riscv-tests is the conformance suite.
  riscv-arch-test checks results against signatures from the Sail model, which its repository
  does not hold, and needs machine-mode CSRs, so it is not run. The plan's S3 and S4 split
  accordingly: the interpreter's equality with the reference is checked in S4, where the
  interpreter is built.
- **ADR-0025, amendment of 2026-12-17**: an `ecall` whose id names no host function traps when
  it runs. The loader cannot refuse it, because the id is a register value; §2 said otherwise.
- **ADR-0025 §2 names the engine, A2**, and §3 is corrected. Under A2 a stack overflow into the
  guard is *stack exhausted*, and memory is declared by the program, not grown. The plan's A1
  halves of D6, D9 and D14–D16 are struck, and D15's reference must be independent of the fast
  path.

### G3 — HRM state and the single-node ledger, closed in CI 2026-12-16 (run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402))
All five gate tests green on `x86_64`, `aarch64` and `arm64`; plan decisions D5–D13 accepted by the
owner 2026-12-16.
Plan: [`docs/18-implementation-plan/06-g3-hrm-state.md`](docs/18-implementation-plan/06-g3-hrm-state.md).
Decisions: [ADR-0024](docs/adr/0024-g3-ledger-foundations.md).

#### Added
- **ADR-0024**: output disclosure on `Transaction`; redb behind a `StateStore` trait instead of
  RocksDB; an owned, specified sparse Merkle tree instead of the `jmt` crate; transparent v1
  semantics (pay-to-public-key signature logic, a per-network `spender_binding`, genesis-only
  supply with exact per-label balance).
- **`crates/hux-state`** (G3 · S3): a new crate, `hux-state → hux-types → hux-crypto`, with the
  sparse Merkle set behind every `state_root`. Incremental insert/remove in O(depth) over a
  `NodeSource` with an uncommitted overlay, digest-checked loads, and a reference root computed
  straight from the definition. Tested by 12,000 random steps against the reference, permutation
  invariance of root *and* stored nodes, and golden roots derived from the formula.
- **`tx_root`** (G3 · S4): `hux_types::consensus::tx_root` and `Block::compute_tx_root`, a Merkle
  tree over the body's `TxId`s with odd-node promotion (no CVE-2012-2459 duplication), pinned.
- **The state-transition function** (G3 · S5): `hux_state::stf::validate`, a pure validity
  predicate with ten ordered checks (HRM §2, decisions D7–D10) and a named `InvalidTx` for each;
  `PendingState`, the overlay a block is applied into; `StateStore` with an in-memory
  implementation and stale-commit refusal; signature logic (`logic`); `LedgerParams` with the
  §3.4 weight coefficients and devnet limits; a transaction `builder` that reaches the weight
  fixed point. **G3-T1** (double spend in all four shapes) and **G3-T3** (conservation under 400
  adversarial steps) are green locally.
- **Blocks, genesis and the ledger** (G3 · S6): `hux_state::ledger::Ledger` builds genesis from a
  `GenesisConfig`, checks a block against the tip (height, parent, shard, a QC for the parent,
  causal non-regression, `tx_root`, block weight limits) and applies it into one overlay, refusing
  it with one of fourteen named `InvalidBlock`s and writing nothing, or committing it atomically
  as the new tip. Stores keep blocks by height, refuse a commit on a moved tip, and refuse a block
  that does not fit the state it carries. State changes are an exact diff, so **G3-T2**
  (24 random orders, one commit) is green locally, and a five-block chain replays from genesis
  to a pinned `state_root` and tip.
- **The ledger on disk** (G3 · S7): `hux_state::store::redb::RedbStore`, redb 2.6 behind
  `StateStore`. Each block commits in one write transaction, durable before `commit` returns,
  with two-phase commit, and a new store is created atomically. The on-disk format (version 1)
  is documented in the module. `hux_state::store::audit()` checks any store against itself:
  both trees walked and digest-checked from their roots, no orphan or missing row, and the tip
  carrying the stored roots. **G3-T5** (crash consistency: SIGKILL at random points, 360 kills
  over 15 runs) is green locally.
- **Witness pruning and snapshots** (G3 · S8, plan decisions D12 and D13):
  `Ledger::prune_witnesses(finalized)` drops every witness at or below a height the caller
  declares final, atomically and incrementally. Block ids, `TxId`s, `tx_root`s, outputs and state
  are unchanged. `hux_state::snapshot::Snapshot` (`Codec`, one canonical encoding per state)
  exports the state at the tip, checked against the reference root, and restores into an empty
  store only if it is the state of the block the caller trusts. **G3-T4** is green locally on both
  stores: a node restored from a snapshot agrees with a full-history node on every later root. The
  snapshot decoder is the ninth fuzz target, and its golden vector is pinned.
- **The G3 gate suite** (G3 · S9): `scripts/g3-gate.sh` runs G3-T1 to G3-T5 and
  replay-to-a-pinned-root by name, refusing a gate test that silently stopped running. It is a
  CI step on every architecture of the matrix, where the crash test runs five more times.
  **Green in CI** (run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402), `x86_64` / `aarch64` / `arm64`, 358 · 0 · 59 each): all five gate
  tests, and 432 crash-test kills, every reopen consistent.
- **Seven hash domains** (G3 · S2): `smt:leaf`, `smt:node`, `txroot:leaf`, `txroot:node`,
  `state-root`, `spender-binding`, `builtin-logic`. The crypto spec now lists every BLAKE3 domain
  (ADR-0010 rule 1), including G2b's four.

#### Changed
- **The specs say what is built** (G3 · S10). The HRM state-transition spec is rewritten from the
  code and marked 🟢 per section. It gives the sets and roots, the ten ordered checks with their
  errors, weight accounting with the devnet limits, the eight block checks, genesis, pruning and
  snapshots, and block-level causality, with a table of where each part is built and which test
  proves it. Program logic (G4), the causal frontier (G6) and sharding stay 🟡. Data-model §3.3
  and §3.4 give `tx_root`, `state_root` and weight accounting. v1 scope: the four ledger boxes
  ticked, 11 of 21.
- **`Transaction` gains `outputs: Vec<Resource>`** after its witnesses (G3 · S1, ADR-0024 §1).
  `outputs[i]` must open `body.created[i]`, checked at decode wherever the transaction is
  nested. It is outside `TxId` and the signed bytes, and not prunable. `transaction_v1` and
  `block_v1` golden encodings re-pinned by splicing; the pinned `TxId`, commitment and `BlockId`
  are unchanged.

### G2b — consensus encoding, closed in CI 2026-12-15 (run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559))
Plan: [`docs/18-implementation-plan/05-g2b-consensus-encoding.md`](docs/18-implementation-plan/05-g2b-consensus-encoding.md).

#### Added
- **Fuzz targets for every canonical decoder (G2b · E8)** — `fuzz/`, its own Cargo workspace on
  a pinned nightly (`nightly-2026-12-01`), so the workspace's stable pin (1.88) and the reproducible
  build are untouched. Eight libFuzzer targets, one per `impl Codec`: `Resource`, `Transaction`,
  `BlockHeader`, `Block`, `Vote`, `QuorumCertificate`, `GossipMessage`, `DhtEntry`. Each checks
  that no input panics and every accepted input re-encodes to exactly itself. Seeded from the
  frozen golden vectors. A `canary` build proves each target reaches its own decoder.
  `scripts/fuzz.sh` drives it (`check`, `run`, `canary`, `sync-lock`); see `fuzz/README.md`.
- **CI job `fuzz`**: lint the harness, run the canary, fuzz each decoder for 60 s, upload any
  reproducer. The static-gates job also runs `scripts/fuzz.sh check`, which fails if a decoder
  has no target or `fuzz/Cargo.lock` drifts from `Cargo.lock`.
- **The consensus types (G2b · E2–E7)** in `hux_types::consensus` — `Resource`, `TxBody`,
  `Transaction`, `BlockHeader`, `Block`, `Vote`, `QuorumCertificate` — on the one `Codec`, with
  golden encodings and a pinned commitment, `TxId` and `BlockId`. **`TxId` excludes witnesses**
  (G2-T3, both halves), so signatures can be pruned after finality.
- **BLAKE3-256 behind a domain-separated `Hasher` trait (G2b · E1)**, KAT-pinned against the
  BLAKE3 team's vectors and confined to `hash/blake3_256.rs` by the encapsulation check.

#### Changed
- **`check-primitive-encapsulation.sh` also scans `fuzz/`**, so a harness cannot decode with
  `postcard` directly and fuzz a decoder no node runs.
- **Data-model §3 and consensus §3 state frozen layouts**, not shapes (G2b · E9).

### Security — dependency advisories, 2026-12-15 ([ADR-0023](docs/adr/0023-toolchain-1-88-and-libp2p-0-57.md))
All fourteen RustSec advisories published against the lockfile since Layer 0 closed are fixed,
along with one yanked release. **No `deny.toml` ignore was added.**
- **Toolchain: rustc 1.85.0 → 1.88.0**, and the reproducible-build container moves to
  `rust:1.88.0-bookworm`, pinned by digest. Required by the next item.
- **libp2p 0.56 → 0.57.1** (`libp2p-gossipsub` 0.50.1, `libp2p-identity` 0.3.1). Fixes
  **RUSTSEC-2026-0534**: a peer could exhaust a node's memory with PRUNE messages naming topics
  it never joined. No source change was needed; ADR-0021's identity mechanism is re-verified.
- **`bip32` 0.5.3 → 0.6.0**: retires the `crypto-bigint` 0.5 timing advisory (RUSTSEC-2026-0387)
  from key derivation. Every derived seed is byte-identical (HD tests, KATs, both walkthroughs).
- Patch updates: rustls 0.23.49 (four advisories, incl. a downgrade of later connections to
  classical key exchange), rustls-webpki 0.103.17, ctutils 0.4.9, tokio 1.54.2, url 2.5.9,
  serde_json 1.0.157, pin-project-lite 0.2.19 (yanked 0.2.17); curve25519-dalek 5.1.0 via libp2p.
- `multibase` hold lifted (0.9.3). Clippy 1.88's `uninlined_format_args`: 19 mechanical fixes.

### Layer 0 complete — 2026-10-08
**G1, G2a and G5 closed**, green on the three-architecture CI matrix (run [37746269760](https://github.com/ArunBabu98/huxplex/actions/runs/37746269760): x86_64, aarch64,
arm64, 274 passed · 0 failed · 59 ignored per leg). With G0 (2026-09-23), Layer 0 as defined by
[ADR-0022](docs/adr/0022-g2-split-wire-and-consensus-encoding.md) is complete.

### Fixed — from the pre-close review (docs/20-completion/01-outstanding-work.md, R1–R11)
- **DHT rollback (G5-T5):** a publisher's old, genuinely signed record could be replayed over its
  newer one. `DhtEntry` gains a signed `seq`; the v1 wire golden vector was re-cut before G2a closed.
- **A GossipSub-graylisted offender stayed connected.** Graylisting now bans and disconnects.
- **Muxer panic** on re-polling a closed connection; **`remove_listener` killed outbound
  connections**; an undrained accept queue on dial-only endpoints.
- **Resource bounds** against hostile peers: connection limits, discovery-dial target, bounded
  events (dropped when full), forgotten idle peers, capped dial-config cache, bounded accept hand-off.
- Two CI-only test races (G5 exit routing tables; G5-T3 mesh timing).

### Added
- **The transport (G5)** — `hux-network`: QUIC (quinn) behind libp2p's `Transport` trait, TLS 1.3
  with **native ML-DSA-44 certificates** (`SignatureScheme` 0x0904), `X25519MLKEM768` as the only
  key exchange, mandatory mutual authentication, ALPN `huxplex/{network}/1`, 1-RTT resumption on,
  0-RTT off ([ADR-0019](docs/adr/0019-transport-authentication.md)). The libp2p `PeerId` is the
  identity-multihash encoding of the Huxplex one ([ADR-0021](docs/adr/0021-peer-identity-across-libp2p.md)).
  A `Node` runs GossipSub (validate-before-forward, content-addressed ids) and Kademlia (records
  accepted only if valid, on-network and keyed by their signer), driven by a peer lifecycle with
  backoff and offence-based bans. G5-T1…T7 and the 5-node exit test pass, including a live
  attacker peer, 20% packet loss with a healed partition, and the 3× amplification limit
  **measured on the wire**.
- **Canonical wire encoding (G2a)** — new crate `hux-types` with the one canonical `Codec`
  (postcard, decode-re-encode-compare). `GossipMessage` and `DhtEntry` carry the `(role, version)`
  descriptor first and inside the signed bytes, closing **G1-T6**. Golden encodings freeze the
  format; 10⁶ random inputs never panic or decode non-canonically.
- **SLH-DSA-SHAKE-128s (G1 · C7/C8)** on `fips205`, with a RustCrypto `slh-dsa` differential;
  the 22 gated SLH-DSA tests un-ignored. **G1-T1** complete: a suite-v2 rotation of one role.
- **X25519 + ML-KEM-768 hybrid KEM and the `Kem` trait (G1 · B5)**; **G1-T5** green.
- **Byte-exact KATs (G1 · C10)** for ML-DSA-44, ML-KEM-768, SLH-DSA and the hybrid in
  `crates/hux-crypto/tests/kat/`, each reproduced by an independent implementation.
- **libcrux ↔ aws-lc-rs ML-DSA differential (G1 · C11).**
- **The context-string registry as code** (`hux_crypto::context`) and an exhaustive **G1-T2** sweep.

### Changed
- **Signing randomness is sealed (G1 · C9).** `Signer::sign` takes a `SigningRandomness` only
  `hux-crypto` can construct; the deterministic path exists only in test builds. The raw
  `sig::ml_dsa::sign` is crate-private.
- **Sizes come from the scheme (G1 · C6).** `SchemeSizes` gained `signing_randomness`;
  `Keypair::generate_from_seed` added for schemes whose seed is not 32 bytes.
- **Wire format of `GossipMessage` / `DhtEntry` (breaking).** Signed over the canonical encoding
  of every other field; `network` is now `context::Network`; topics must be canonical; DHT records
  must be keyed by their signer's `PeerId`.
- **Reproducible builds cover C (G0-7).** The CI job runs in a digest-pinned container and
  `check-reproducible.sh` also compares AWS-LC's rlib; `deny.toml` bans aws-lc-rs's `fips` feature.
- **Byte-exact KATs for SHAKE-256 and HKDF-SHA-256 session keys (G1 · C10, in part)** —
  `crates/hux-crypto/tests/kat_hashes.rs`. Includes all three vectors at the 1,312-byte ML-DSA-44
  key length, the only length that occurs when deriving a `PeerId`, and the published FIPS 202
  empty-input value, which is checkable against an external authority rather than only against
  this project's history. **C10 was recorded as blocked on C9; that dependency was too broad** —
  C9 blocks *signature* KATs, which need pinned randomness. Hashes and KDFs take none, so their
  vectors were always committable.
- **The algorithm-suite registry (G1 · C1–C5).** Resolution is `(role, suite version) → primitive`
  ([ADR-0018](docs/adr/0018-signature-role-profiles.md), [crypto spec §1.1](docs/15-specifications/02-cryptography-spec.md)).
  `SigRole` carries the five roles with discriminants **asserted equal to `KeyPurpose` at compile
  time** — a runtime test can be deleted; a `const` assertion stops the crate compiling.
  `SuiteVersion`, `AlgoSuite` and an append-only table complete the descriptor. Unknown roles,
  versions and scheme identifiers all fail closed with distinct errors, and **zero is never a
  valid identifier**, so a zeroed field cannot be mistaken for v1. 16 conformance tests cover
  G1-T4 (green), and the structural halves of G1-T1 and G1-T6.
- **`Signer` and `Verifier` as separate traits.** Verifying is not signing: a light client or an
  archival verifier validating history under a retired suite must verify with no capacity to
  sign — exactly what ADR-0018 rule V5 requires. `traits::verifier()` returns a handle that
  cannot sign, making the absence of that capability a type-level fact rather than a review
  comment. (`Kem`/`Hasher` are deliberately deferred: each has one candidate implementation
  today, and a trait written against one implementation encodes its shape.)
- **`scripts/check-primitive-encapsulation.sh` (G1 · C4)** — fails if any Rust source names
  `libcrux_ml_dsa` or `libcrux_ml_kem` outside its single designated module. In CI and
  `verify-layer0.sh`, and **verified to fail on an injected violation**, not merely to pass on a
  clean tree. The agility thesis is that no layer above the registry knows its algorithm; one
  direct call falsifies it, and looks like ordinary working code in review.
- Repository engineering scaffolding: `LICENSE` (Apache-2.0), `NOTICE`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, this changelog, lint/toolchain config (`rustfmt.toml`, `clippy.toml`,
  `deny.toml`, `rust-toolchain.toml`), and CI (`.github/workflows/`).
- `docs/14-use-cases/` — use cases, applications & impacts catalogue.
- `docs/15-specifications/` — normative specification layer: data model & encoding, cryptography
  spec with context-string registry and test vectors, HRM state-transition spec, consensus spec,
  network wire protocol, and the frozen v1 scope contract.
- ADR-0010 (hash function), ADR-0011 (canonical serialization), ADR-0012 (network transport),
  ADR-0013 (`did:huxplex` method), ADR-0014 (validator key management & custody).
- `docs/brainstorming/01-layer0-technology-review-2026.md` — non-normative review of every
  Layer-0 choice against the September 2026 state of the art, with ten actions arising.
- New open problems: R-A9 (key-rotation cadence vs. the 190k-signature ML-DSA sign-leakage
  bound), R-A10 (side-channel/fault test methodology), R-B11 (erasure-coded block broadcast vs.
  GossipSub), R-B12 (QUIC anti-amplification vs. PQ handshake size).
- New gate tests: G1-T6 (signature role confusion is rejected), G5-T6 (handshake respects
  QUIC's 3× amplification limit).

- **ADR-0018** — signature role profiles: the suite descriptor is `(role, version)`, with
  `Transaction` / `QuorumCert` / `Identity` / `Governance` roles and seven versioning rules
  (roles added never removed, roles version independently, old pairs verifiable forever). All
  four roles resolve to the algorithms ADR-0002 already chose, so v1's wire bytes are unchanged.
- `DhtEntry` is now network-parameterized (`dht_entry_context(network)`), closing the last
  implementation site that hard-coded `huxplex-mainnet:`. New test
  `test_dht_entry_cross_network_replay_fails`.
- **ADR-0019** — transport authentication: **native ML-DSA-44 TLS certificates over QUIC**,
  mutual auth, ALPN `huxplex/{network}/1`, 1-RTT resumption without 0-RTT early data, client
  Initial padded against RFC 9000 §8.1. Enabled by `draft-ietf-tls-mldsa-06`
  (`SignatureScheme` 0x0904) and rustls 0.23.44 (2026-09-07). Rejected: bespoke handshake,
  libp2p-style certificate extension, and AuthKEM/KEMTLS (individual draft with no IETF standing;
  requires a long-term KEM key as identity; no non-repudiation).
- New gate test **G5-T7** — TLS `CertificateVerify` signatures and Huxplex protocol signatures
  must not be interchangeable.
- **BIP32 key purposes.** The derivation path gains a purpose level —
  `m/44'/931931'/{purpose}'/0'/{index}'` — with `KeyPurpose::{Transaction, QuorumCert, Identity,
  Governance, Transport}` matching the ADR-0018 roles. Purpose `1'` is **reserved** so a future
  aggregating quorum-certificate scheme can own a key tree without colliding with session keys;
  purpose `4'` is the TLS certificate key, held apart from the consensus key because a TLS stack
  needs the raw private key and that would defeat ADR-0014's remote-signer isolation. Purpose `0'`
  reproduces the original path byte-for-byte, so no existing key or test vector changed
  (`test_transaction_purpose_reproduces_the_original_path`,
  `test_key_purposes_are_domain_separated_at_the_same_index`). **108 tests pass** (was 105).

- **Cargo workspace.** The single `huxplex` crate is now `crates/hux-crypto` and
  `crates/hux-network`, with shared `[workspace.dependencies]` and `[workspace.lints]`
  (`unsafe_code = "forbid"`, verified live by an `unsafe {}` probe). `hux-network → hux-crypto`,
  never upward — enforced by `scripts/check-layering.sh` in CI, proven by a negative test.
- **Test suites extracted to `crates/*/tests/`**, split by concern: `ml_dsa`, `ml_kem`,
  `domain_separation`, `hd_derivation`, `peer_identity`, `topics`, `envelopes`. Both `lib.rs`
  files dropped from 3,874 / 687 lines to **36 / 10**. Integration tests reach only the public
  API, so an over-broad `pub` now shows up immediately. The four gated stub suites
  (`slh_dsa`, `lb_vrf`, `pq_ssle`, `zk_stark`) stay co-located inside their `#[cfg(test)]`
  modules — moving them to `tests/` would have required making `unimplemented!()` cryptography
  publicly reachable. 112 tests and all 84 `GATE:`-labelled ignores unchanged throughout (the
  tree now stands at 117 / 81 — three vacuously-gated size assertions were un-ignored afterwards,
  and the DHT field-framing fix added two).
- **Reproducible release builds (G0-T2)** — `scripts/check-reproducible.sh` stages two
  independent clean copies of the source, builds each at a canonical path, and compares artifact
  hashes. Runs in CI and via `verify-layer0.sh --full`. Recipe: pinned toolchain + `--locked` +
  `SOURCE_DATE_EPOCH` + `--remap-path-prefix` + **a canonical build path** — the last one is
  required because `--remap-path-prefix` takes the source path as its argument, so two build
  paths give two `RUSTFLAGS` strings, and `RUSTFLAGS` feeds rustc's `-C metadata` hash. Erasing
  the path from the output does not erase it from the flag that erased it.
- **`scripts/verify-layer0.sh`** — one-command verification: formatting, clippy, layering,
  `--locked` build, tests, docs, both walkthroughs, and a determinism re-run, with a PASS/FAIL
  summary. Exits non-zero if anything fails.
- **Self-verifying walkthroughs** — `cargo run -p hux-crypto --example crypto_walkthrough` and
  `cargo run -p hux-network --example network_walkthrough`. Each prints what it is doing and
  asserts it, so they are demonstrations and tests simultaneously. Both run in CI.
- `docs/19-verification/` — how a developer or contributor checks Layer 0 themselves: quick
  start, what each automated check proves, per-property manual procedures for crypto and
  networking, cross-architecture diffing, and an explicit list of what is **not** verifiable yet.
- CI runs an explicit architecture matrix (`x86_64`, `aarch64` Linux, `aarch64` macOS), the
  layering check, the architecture-portability guard, the reproducible-build job, and both
  walkthroughs. It first executed on 2026-09-23 via PR #9 — before that `ci.yml` triggered only on
  `push: [master]` and `pull_request`, and the Layer-0 branch had no PR, so the matrix had never
  run at all. **All three legs green, 115 · 0 · 81 each, with byte-identical derived values.**
- **G0-8 — the architecture-portability guard.** `scripts/check-arch-portability.sh` fails if any
  Rust source calls a backend path directly (`::avx2::`, `::neon::`, `::simd256::`, `::simd128::`,
  `::portable::`); `scripts/check-arch-negative.sh` injects `mlkem768::avx2::generate_key_pair`
  into a throwaway copy of the tree and asserts the compiler rejects it (`E0433`) on aarch64. One
  proves nobody wrote the call, the other proves the build would notice if they did — *a matrix
  that only ever passes does not prove it would catch the regression it exists for.*
- **`cargo test --doc`** in CI and the local harness. No doctests exist today; the run guards the
  case where someone adds one, since `--all-targets` excludes them.
- `docs/20-completion/` — a dated, evidence-backed audit of where the project actually stands
  against its own gates, plus the complete list of what remains to be completed and tested.
  Verdict as of 2026-09-23: **Layer 0 for v1 is roughly 45% complete** — **G0 closed**, G1 about
  half built (the agility registry is in; SLH-DSA, KATs and the hybrid KEX are not), G5 not
  started and blocked on an identity ADR.
- Four secret-hygiene tests and a `zeroize_now()` wipe API.
- `docs/18-implementation-plan/` — how Layer 0 actually gets built: workspace migration, G0/G1/G5
  task breakdowns with per-task acceptance criteria, sequencing rules, five named risks, and
  explicit stop conditions.

### Fixed
- **`DhtEntry` signatures were forgeable across the key/value boundary.** The signed payload was
  the bare concatenation `key || value`, which encodes no field boundary — so `("abc","XY")` and
  `("ab","cXY")` sign identically, and `verify()`, which rebuilds the payload from the record's
  own fields, accepted the re-split. An attacker who observed **any** signed record could
  republish the publisher's signature **under a different DHT key** while holding no key
  material; since the key decides routing, that is routing-table poisoning for free. This
  falsified G5-T5 ("a record signed for one key cannot be republished under another") and was the
  exact ambiguity G2-T2 forbids. The payload is now length-framed —
  `u64_be(len(key)) || key || u64_be(len(value)) || value` — normative in the
  [wire protocol](docs/15-specifications/05-network-wire-protocol.md) and
  [cryptography spec](docs/15-specifications/02-cryptography-spec.md), and pinned by
  `test_dht_entry_key_value_boundary_is_unambiguous` and
  `test_dht_entry_empty_key_and_empty_value_are_distinguishable`. **This changes the signed
  bytes** — free now, since no network exists, and expensive after one does. The three existing
  tamper tests never caught it because they mutate one field at a time, which changes the
  concatenation; this attack preserves it. Tamper-resistance and encoding-unambiguity are
  different properties, and only the second forbids two records sharing one signature.
- **`PrivateKey` leaked secret key material through `Debug`.** A derived `Debug` meant any
  `dbg!`, `{:?}`, `tracing::debug!` or panic message carrying a `Keypair` printed all 2,560
  bytes of the ML-DSA-44 signing key — and validator logs are routinely shipped off-host. The
  type now has a redacting `Debug`, private bytes behind a deliberately awkward
  `expose_secret()`, `ZeroizeOnDrop`, and **constant-time** equality (a byte-wise `==` on secret
  material short-circuits and is a timing oracle). Found during the September 2026 decision
  review, not by a test — which is why four tests now pin it.

### Changed
- **SHAKE-256 moved from RustCrypto `sha3` to `libcrux-sha3`,** retiring `sha3` from the
  workspace. `libcrux-sha3` was already in the tree (pulled by `libcrux-ml-dsa` and
  `libcrux-ml-kem`), so this adds nothing new to the supply chain while removing a vendor from an
  **identity-critical** primitive — `PeerId = SHAKE-256(ml_dsa_pk)[..32]`. It is also the
  formally-verified vendor the dependency policy already names for the PQ primitives. The
  migration was proven byte-neutral *before* it was made, by differential test against the
  outgoing implementation, and the result committed as KATs so the property stays guarded once
  the old crate is gone. SHAKE now lives in `hux-crypto`, so **`hux-network` names no
  cryptographic vendor at all** and is down to three dependencies; the C4 encapsulation guard
  covers `libcrux_sha3` as a third confined vendor.
- **Four build decisions recorded 2026-09-22.** (1) The **workspace split happens at G0**, before
  the agility registry ([ADR-0005](docs/adr/0005-build-strategy.md) amendment). (2) SLH-DSA-128s
  is implemented on **`fips205`**, with RustCrypto **`slh-dsa`** as a CI differential oracle.
  (3) Session-key rotation cadence is **50,000 signatures or 7 days** — ≈4× margin under the
  190k sign-leakage bound ([ADR-0014](docs/adr/0014-validator-key-management.md) amendment,
  closing R-A9). (4) **`aws-lc-rs` accepted on five conditions** (non-FIPS only, pinned versions,
  C-toolchain pin, libcrux↔AWS-LC differential test, revisit if a verified pure-Rust provider
  appears) — recorded against principles 12 and 15, **not** principle 8: AWS-LC sits inside that
  principle's "vetted, audited cryptographic primitive code" carve-out, and the real tension is
  unverified crypto alongside formally verified `libcrux`.
- `docs/10-development/repository-structure.md` — migration steps dated to gates, plus a new
  **dependency policy for third-party cryptography** table and the rule that two implementations
  of one primitive require a CI differential test.
- G0 gains items 6–8: the workspace split, the `PrivateKey` `Debug` **secret-leak bug**, and the
  C-toolchain pin that G0-T2 now depends on.
- **Decisions closed 2026-09-22** in `docs/15-specifications/02-cryptography-spec.md`: hedged
  ML-DSA signing confirmed as normative (with a required production/test API split so KAT
  fixtures stay byte-exact); every context string network-parameterized; `peer_a`/`peer_b`
  directional derivation fixed as **initiator-first**. All three of that spec's standing open
  questions are now closed.
- `docs/15-specifications/05-network-wire-protocol.md` — **§2 rewritten** from a bespoke
  four-flight handshake to standard TLS 1.3 with native ML-DSA certificates (ADR-0019); new §5.1
  making it normative that **GossipSub is not fixed as the permanent block path**, and that no
  consensus object's validity may depend on how it was disseminated.
- `docs/adr/0012-network-transport.md` — amended: rules 4 (handshake) and 5 (no separate
  transport key) superseded by ADR-0019; rules 1–3 and 6 stand. The QUIC-vs-Noise sub-decision is
  closed — neither, because ML-DSA now enters TLS natively.
- The retired context `huxplex-{network}:tls:handshake:v1` is struck from the registry and will
  not be recycled; transport network separation moves to ALPN.
- `docs/02-architecture/cryptography.md` — added signature **role separation** (T-class /
  Q-class / identity / governance), a quorum-certificate aggregation candidate table
  (Chipmunk / Lemur+ / STARK-compressed, all stateful), and an implementation-attack section.
  Suite table marks ML-DSA-44 and LB-VRF as under review.
- `docs/02-architecture/networking.md` — split propagation by traffic shape (erasure-coded
  broadcast for blocks, GossipSub for mempool/intents/control), added the QUIC
  anti-amplification byte budget, and **answered** the standing open question about libp2p:
  upstream's post-quantum work covers confidentiality only, so the ML-DSA authentication
  transport is ours regardless.
- Dated review notes appended to ADR-0002, ADR-0012 and ADR-0014. **No accepted decision is
  changed** — the notes record evidence for the ADRs that will amend them (`0018`–`0020`).
- `docs/11-research/open-problems.md` — R-A1 reframed from "does PQ aggregation exist?" to a
  candidate comparison; R-A2 scoped per-role; R-A3 updated LB-VRF → iVRF.
- `docs/17-landscape-2026.md` §6 — what other chains shipped at L0 (BSC, Sui, StarkNet,
  Ethereum) and the move to erasure-coded block propagation.

### Notes
- No functional/code changes to the crypto or network primitives in this entry — documentation,
  decisions, and tooling only.

## [0.1.0] - 2026

### Added
- Post-quantum cryptographic primitives: ML-DSA-44 sign/verify, ML-KEM-768 KEM with HKDF session
  key derivation, BIP32 → ML-DSA seed derivation (`m/44'/931931'/0'/0'/{i}'`), and
  domain-separated context strings with cross-context replay tests.
- Networking primitive types: `PeerId` (SHAKE-256 of the ML-DSA-44 public key), signed
  `GossipMessage`, and signed Kademlia `DhtEntry`.

[Unreleased]: https://github.com/ArunBabu98/huxplex/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ArunBabu98/huxplex/releases/tag/v0.1.0
