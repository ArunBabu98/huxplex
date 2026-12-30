# `fuzz/` — every canonical decoder, and the HuxVM, parallel-validation and consensus oracles, under libFuzzer

> Gate **G2b**, task **E8** ([plan](../docs/18-implementation-plan/05-g2b-consensus-encoding.md)).
> G2's exit criterion is *"fuzz target in CI"*; this directory is that target, for both halves of
> the gate: the consensus types (G2b) and the wire envelopes (G2a).
>
> Gate **G4**, task **S10** ([plan](../docs/18-implementation-plan/07-g4-huxvm-execution.md)) adds
> three **oracle targets**: the deploy path, the interpreter against its reference, and parallel
> validation against sequential ([below](#the-oracle-targets-g4--s10)).
>
> Gate **G6**, task **S10** ([plan](../docs/18-implementation-plan/08-g6-qbft-consensus.md), D32)
> adds a fourth: the consensus core under schedules the fuzzer chooses, held to the simulator's
> invariants.

Decoders are the node's largest untrusted-input surface. Every byte a peer sends reaches one of
them before anything else looks at it. The unit tests (**G2-T4**) already throw 10⁶ random
strings and 2×10⁴ mutations at each decoder; a fuzzer differs in being **coverage-guided**. It
keeps the inputs that reach new code and mutates those, so it gets deep into a nested `Block`
where blind randomness stalls at the first field.

## What is fuzzed

One target per `impl Codec` in the workspace. `scripts/fuzz.sh check` fails the build if a
decoder has no target.

| Target | Decoder | Seeds (the frozen golden vectors) |
|---|---|---|
| `decode_resource` | `hux_types::consensus::Resource` | `crates/hux-types/tests/consensus/resource_v1.hex` |
| `decode_transaction` | `hux_types::consensus::Transaction` (a slash, `LogicProof` kind 4, G7 · S4; a parameter change, kind 5, G7 · S5) | `…/consensus/transaction_v1.hex`, `transaction_slash_v1.hex`, `transaction_parameters_v1.hex` |
| `decode_block_header` | `hux_types::consensus::BlockHeader` | `…/consensus/header_v1.hex` |
| `decode_block` | `hux_types::consensus::Block` | `…/consensus/block_v1.hex`, `genesis_v1.hex` |
| `decode_vote` | `hux_types::consensus::Vote` | `…/consensus/vote_v1.hex` |
| `decode_quorum_certificate` | `hux_types::consensus::QuorumCertificate` | `…/consensus/qc_v1.hex` |
| `decode_gossip_message` | `hux_network::message::GossipMessage` | `crates/hux-network/tests/wire/gossip_message_v1.hex` |
| `decode_dht_entry` | `hux_network::message::DhtEntry` | `…/wire/dht_entry_v1.hex` |
| `decode_snapshot` | `hux_state::snapshot::Snapshot` (G3 · S8) | `crates/hux-state/tests/vectors/snapshot_v1.hex` |
| `decode_validator_registration` | `hux_types::consensus::ValidatorRegistration` (G6 · S1) | `…/consensus/registration_v1.hex` |
| `decode_chain_spec` | `hux_types::consensus::ChainSpec` (G6 · S1) | `…/consensus/chain_spec_v1.hex` |
| `decode_evidence` | `hux_types::consensus::Evidence` (G6 · S1; kind 2, G7 · S2) | `…/consensus/evidence_v1.hex`, `evidence_causal_regression_v1.hex` |
| `decode_consensus_message` | `hux_types::consensus::ConsensusMessage` (G6 · S5) | `…/consensus/consensus_proposal_v1.hex` |
| `decode_block_request` | `hux_types::consensus::BlockRequest` (G6 · S5) | `…/consensus/block_request_committed_v1.hex` |
| `decode_block_response` | `hux_types::consensus::BlockResponse` (G6 · S5) | `…/consensus/block_response_committed_v1.hex` |
| `decode_validator_address` | `hux_network::record::ValidatorAddress`, a validator record's value (G7 · S10) | `…/wire/validator_address_v1.hex` |
| `decode_certified_snapshot` | `hux_node::snapshot::CertifiedSnapshot`, `GET /snapshot`'s answer (G7 · S10) | `crates/hux-node/tests/golden/certified_snapshot_v1.hex` |

**The property** (defined once, in [`src/lib.rs`](src/lib.rs)):

1. no input makes a decoder panic, overflow, hang or exhaust memory. AddressSanitizer is on, and
   so are debug assertions with overflow checks;
2. every input a decoder **accepts** re-encodes to exactly itself. That is ADR-0011's
   canonical-decode rule checked against inputs nobody wrote by hand, and it is all of G2-T4's
   "no two inputs decode to one value": `encode` is a function, so two inputs that decode to the
   same value would have to be the same bytes.

Semantic validity is out of scope: balances, quorum size and signature validity belong to G3 and
G6. Decoding verifies no signatures, so the targets need no keys.

## The oracle targets (G4 · S10, G6 · S10, G7 · S6, G7 · S8)

A decoder has one property, so one harness checks them all. Consensus code beyond the decoders
is checked a different way: against an independent implementation of the same rule, which must
agree on every input. The first three are G4's answers to three rows of its risk table; the
fourth is G6's: its "against" is a set of invariants rather than a second implementation. The
fifth is G7's answer to its first risk, that the economy's rules are consensus rules: G4's
oracle, held to fees, slashes and parameter changes. The last two are G7's for the node binary
(S8, plan D19), whose two text parsers read bytes from outside the node: the configuration
subset, held to a full TOML parser, and the HTTP request head, held to its own contract.

| Target | Checks | Against | Seeds |
|---|---|---|---|
| `vm_validate` | `hux_vm::validate_program` on any bytes: no panic, linear (libFuzzer's 10 s timeout); an accepted program is the canonical encoding of its own fields; the loader's charge for entering a block at every instruction (`meter::block_costs`, the gas path) | the reference's walk of the same block, with its own decoder (`reference::block_charge`) | the 66 riscv-tests conformance programs and the Rust-built hash locks (`crates/hux-vm/tests/{conformance/vectors,vectors}`) |
| `vm_execute` | the interpreter, on both inputs of `hux-vm`'s fixture transaction, with 200,000 gas and again one unit short of what an exiting run spent | the reference (plan D15): outcome, gas and verified witnesses equal, and one unit short is out of gas | the same programs; mutations of their code words mostly stay valid, and run |
| `parallel_block` | `Ledger::check_block_on` at 1–8 workers, and `propose`, on blocks assembled from G4-T4's signed transactions in any order: chains cut or reordered, repeats, deploys and uses swapped, faults interleaved | `check_block_sequential` (the G3 path, D18's oracle): the same changes or the same first error, every check answered by the memo; a proposal equal to sequential application | [`seeds/parallel_block/`](seeds/parallel_block): three valid blocks, whole even cases of G4-T4 |
| `economy_block` | `Ledger::check_block_on` at 1–8 workers, and `propose`, on blocks assembled from a pool of signed fee-paying payments, slashes and parameter changes (G7 · S6), on a governed chain at genesis (price 1) or one block after a committed change (price 2): fees paid under one price and judged under the other, a bond slashed twice, two changes of one resource, forged evidence, short, repeated and foreign quorums, unsafe limits, each between valid transactions | `check_block_sequential`, as for `parallel_block`; a proposal equal to sequential application under the chain's authority and the parameters in force | [`seeds/economy_block/`](seeds/economy_block): three valid blocks, each holding a slash and a change, on both states |
| `consensus_sim` | four real `hux-consensus` cores in `hux-consensus`'s simulator (G6 · S4) for two heights, with the Byzantine strategy, its position, the time the network turns synchronous, the drop and duplicate rates, a partition until then (one node cut off, or two against two), and every delay and reordering taken from the input | the simulator's invariants, checked after every event: agreement; only valid blocks decided, each with a certificate `verify_qc` passes; no honest core asks for two votes at one slot, or votes for a block the ledger refuses; after GST, rounds synchronise and every height decides within its bound | [`seeds/consensus_sim/`](seeds/consensus_sim): one per strategy and none, most with a partition, each deciding both heights |
| `parse_config` | `hux_node::config::subset::parse`, the node's configuration language, on any UTF-8 text: no panic; whatever it accepts | the `toml` crate (1.x, `parse` and `serde` only; a dependency of this crate alone, listed among `scripts/fuzz.sh`'s fuzz-only packages): it accepts the text too, with the same keys and the same values | [`seeds/parse_config/`](seeds/parse_config): a devnet node's configuration as `scripts/devnet.sh` writes it, and one with CRLF lines, both escapes, a comment after a value, an empty list and the largest integer |
| `parse_http` | `hux_node::http::parse` on every prefix of the input: no panic; a request read whole has a body within `MAX_BODY` | its own contract: once it answers `Complete` or `Refused` for a prefix, every longer prefix gets the same answer (the connection loop acts on the first verdict, so a later byte that changed it would be a request misread) | [`seeds/parse_http/`](seeds/parse_http): a `POST /transactions` with a body, a `GET /status` in HTTP/1.0 and a `GET /metrics` |

Their harness is in [`src/vm.rs`](src/vm.rs), [`src/parallel.rs`](src/parallel.rs),
[`src/economy.rs`](src/economy.rs), [`src/consensus.rs`](src/consensus.rs) and [`src/node.rs`](src/node.rs). The fixtures are the tests' own, included by path:
`hux-vm`'s fixture transaction, `hux-state`'s test fixtures with G4-T4's chain and block generator
(`tests/common/blocks.rs`), and `hux-consensus`'s simulator (`tests/sim/mod.rs`), whose random
choices read the input's bytes while they last (its `Config::choices`). The parallel
target signs nothing while fuzzing: G4-T4's world is built on the first input and reused.

**Their canary** is a reachability proof too, one level deeper: with `canary` on, a target
panics when its input reaches the comparison it exists for (a program accepted, a program run to
its exit, a valid block validated both ways, every height decided), with the marker `HUX-FUZZ-CANARY[<target>:<what>]`.
Each must crash on its canary seeds. A parallel target whose blocks never got past the first
transaction would be green; this rules it out.

`scripts/fuzz.sh check` holds them in a second table, `ORACLES` (target, harness function,
seeds, canary seeds, canary label): each needs a `[[bin]]`, a target file calling its harness,
and seeds that exist.

## Running it

Needs the nightly pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (rustup installs it
on first use inside this directory) and `cargo-fuzz`:

```bash
cargo install cargo-fuzz --version 0.13.2 --locked

./scripts/fuzz.sh check          # static: the table, seeds and lockfile agree with the code
./scripts/fuzz.sh canary         # every target reaches its own decoder (≈ 1 min with the build)
./scripts/fuzz.sh run 60         # fuzz every target for 60 s
./scripts/fuzz.sh run 600 decode_block   # one target, longer
```

Run the script from the repository root or anywhere else: it resolves paths itself. `cargo fuzz`
must run **inside `fuzz/`**, which is how the script calls it. From the root, rustup would pick
the workspace's 1.88 toolchain, which cannot build the instrumentation.

### A crash

libFuzzer stops at the first failure and saves the input to `fuzz/artifacts/<target>/`. In CI
the same directory is uploaded as the `fuzz-artifacts` artifact. To reproduce and minimise:

```bash
cd fuzz
cargo fuzz run  decode_block artifacts/decode_block/crash-<hash>   # replays the one input
cargo fuzz tmin decode_block artifacts/decode_block/crash-<hash>   # shrinks it
```

A minimised reproducer belongs in the unit tests as a regression case (G2-T2 for a non-canonical
acceptance, a plain `decode` call for a panic), next to the fix. The fuzz corpus is not a test
suite anyone reads.

## Why each piece exists

**The canary** (`--features canary`, run by `scripts/fuzz.sh canary`). The harness panics as
soon as a decoder *accepts* an input, printing `HUX-FUZZ-CANARY[<type name>]`. Each target
must crash on its own golden vector, with its own type's name. A fuzz run that never reaches the
decoder is green, and so is one wired to the wrong decoder. Only a deliberate crash tells them
apart from a real pass, and it also proves that a crash fails the CI step. This is E8's
acceptance criterion: *"a seeded crash input proves the target reaches the decoder."*

**The seeds are the golden vectors**, decoded from hex at run time into `corpus/<target>/`.
Each frozen encoding has one copy in the repository, so the corpus can never drift from what the
freeze tests pin. libFuzzer starts from a fully valid object instead of having to discover the
`(role, version)` descriptor byte by byte. Discovered inputs are not committed. CI carries them
between runs in its cache, so coverage accumulates without growing the repository.

**The lockfile check.** `fuzz/` is its own Cargo workspace, with its own `Cargo.lock`. If its
`serde` or `postcard` drifted from the root lockfile, the fuzzer would test a decoder that no node
runs, and pass. `scripts/fuzz.sh check` therefore requires every package shared with the root
`Cargo.lock` to be at the version the root pins. The only packages allowed beyond those are the
harness, `libfuzzer-sys` and `arbitrary`. After a dependency bump in the workspace:

```bash
./scripts/fuzz.sh sync-lock      # re-derive fuzz/Cargo.lock from Cargo.lock, then check
```

**Its own workspace and toolchain.** The instrumentation is nightly-only, and the workspace is
pinned to 1.88.0 for reproducible builds (G0-T2). A separate workspace keeps the fuzz crate out of
`cargo build --workspace`, the reproducible-build comparison and `cargo deny`. It ships nothing
and runs only in the CI `fuzz` job. libFuzzer itself is LLVM's (Apache-2.0 WITH LLVM-exception),
compiled from C++ by `libfuzzer-sys`.

**`#![forbid(unsafe_code)]` on the harness, not in `[lints]`.** `fuzz_target!` must export the
libFuzzer entry point with `#[unsafe(no_mangle)]`, which a manifest-wide `forbid` would reject.
The harness library, where the code is, keeps the workspace rule.

## Adding a decoder

When a new type gets `impl Codec`, `scripts/fuzz.sh check` fails until it is fuzzed:

1. Commit its golden encoding under the crate's `tests/` (the freeze needs one anyway).
2. Add `fuzz_targets/decode_<type>.rs`: copy an existing target and change the type.
3. Add its `[[bin]]` to [`Cargo.toml`](Cargo.toml) and its row (target, type, seeds) to the
   `TARGETS` table in [`scripts/fuzz.sh`](../scripts/fuzz.sh).
4. `./scripts/fuzz.sh check && ./scripts/fuzz.sh canary && ./scripts/fuzz.sh run 60 decode_<type>`.

## Bumping the toolchain or cargo-fuzz

Both are pinned: the nightly in `rust-toolchain.toml`, cargo-fuzz in the CI `fuzz` job and in
this file. Bump them together, then run `canary` and a `run`. A newer nightly is also how new
compiler lints reach the production crates first. `nightly-2026-12-01` (rustc 1.102) flags
libp2p's `#[derive(NetworkBehaviour)]` in `hux-network/src/node.rs` with `unreachable_code`;
stable 1.98.1 does not. Here it is only a warning, capped because `hux-network` is a path
dependency of this workspace. If the lint reaches a stable release, though, moving the workspace
pin to that release will fail `clippy -D warnings`. Recorded as an open item in
[`docs/20-completion/01-outstanding-work.md`](../docs/20-completion/01-outstanding-work.md#open-items).
