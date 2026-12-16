# 05 — G2b · Consensus encoding

> **Entry:** G1 (the `(role, version)` registry) and G2a (the one `Codec`). **Unblocks:** G3.
> Outside Layer 0 — [ADR-0022](../adr/0022-g2-split-wire-and-consensus-encoding.md) puts G2b
> before G3 and after the wire half.
>
> Implements [data-model spec §3](../15-specifications/01-data-model-and-encoding.md) and the
> `Vote` / `QuorumCertificate` shapes of [consensus spec §3](../15-specifications/04-consensus-spec.md)
> on the **existing** `hux_types::codec`. ADR-0022 forbids a second encoder: every type below
> encodes through `to_canonical` / `from_canonical`, and nothing else in the workspace names
> `postcard`.
>
> **Status: 🟢 CLOSED 2026-12-15 in CI**, run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559) on PR
> [#27](https://github.com/ArunBabu98/huxplex/pull/27) at `b42115a`, on rustc 1.88.0. Every job
> passed. The test legs ran on `uname -m` = `x86_64`, `aarch64` and `arm64`, each **300 passed · 0
> failed · 59 ignored** (297 + 3 doctests), and the first `fuzz` job ran 2.0–12.2 million inputs
> per decoder with no finding. E1–E9 all done; decisions D1–D5 accepted 2026-10-08, with D5's
> derivation clause deferred (see § *As built*). **Merged 2026-12-15** as `b045e76`, after #24 and
> #28. **Amended by G3 · S1** ([ADR-0024](../adr/0024-g3-ledger-foundations.md) §1): `Transaction`
> gained the `outputs` section and `transaction_v1` / `block_v1` were re-pinned; the pinned `TxId`,
> commitment and `BlockId` are unchanged.

## Why this gate is load-bearing

Two nodes that encode one transaction differently will fork, and two byte strings that decode to
one transaction give an attacker two `TxId`s for it. G2a closed that for the two wire envelopes;
G2b closes it for everything that lives in state. It is also where **witness exclusion** is
decided, and that decision cannot be revisited after G3 starts storing `TxId`s: post-finality
signature pruning — the answer to PQ signature bloat (risk #2) — depends on `TxId` never
covering a signature.

## The shape to build

```
crates/hux-crypto/src/
├── hash/blake3.rs          # the ONLY file permitted to name `blake3`  (E1)
└── traits.rs               # + Hasher                                   (E1)

crates/hux-types/src/
├── codec.rs                # unchanged — the one encoder
├── wire.rs                 # unchanged — WireSuite, WireSignature, …
└── consensus/
    ├── mod.rs              # Hash32, ShardId, Amount, size bounds       (E2)
    ├── resource.rs         # Resource, ResourceCommitment, Nullifier    (E3)
    ├── transaction.rs      # TxWeight, LogicProof, TxBody, Transaction, TxId  (E4)
    ├── block.rs            # CausalStamp, BlockHeader, BlockId, Block   (E5)
    └── vote.rs             # VotePhase, Vote, QuorumCertificate         (E6)

crates/hux-types/tests/consensus_encoding.rs   # G2-T1…T4, golden vectors (E7)
fuzz/                                           # cargo-fuzz targets, outside the workspace (E8)
```

`hux-types` already depends on `hux-crypto`; nothing new crosses the layering rule. BLAKE3 goes
into `hux-crypto`, not `hux-types`, because a hash is a primitive and C4 confines primitives to
the registry crate.

## Rules every type follows

These are the G2a rules, restated as acceptance criteria so no type quietly skips one.

1. **One wire struct per type, `serde`-derived, private.** The public type converts to and from it,
   as `GossipMessage` ↔ `GossipWire` does. Field order in the wire struct **is** the frozen layout.
2. **Identifiers by registry code.** The descriptor is `WireSuite`, signatures are
   `WireSignature`, keys `WirePublicKey` — never a serde variant index.
3. **Fixed widths, frozen per type in this file's § *Layouts* as each lands** (data-model open
   question #1). Changing one after its golden vector is committed is a new object version.
4. **Collections:** sequences keep their order (it is meaningful: `consumed[i]` ↔ `nullifiers[i]`).
   Maps are `BTreeMap`, which postcard writes sorted; `from_canonical`'s re-encode check then
   rejects unsorted or duplicate keys with no extra code.
5. **A `MAX_*_LEN` per top-level type**, checked by `from_canonical` before decoding.
6. **Every hash is domain-separated** (see decision D1).

## Tasks

| ID | Task | Acceptance |
|---|---|---|
| **E1** ✅ | `Hasher` trait and **BLAKE3** in `hux-crypto` (`hash/blake3.rs`), deferred to this gate by G1 decision (2) because BLAKE3 is the second hash. `blake3` added to `check-primitive-encapsulation.sh`. | BLAKE3 official test vectors as a KAT (`tests/kat/`), reproduced by a second implementation; the encapsulation check **fails on an injected `blake3::` call** outside `hash/blake3.rs`; SHAKE-256 also served through `Hasher` with no change to its KATs |
| **E2** ✅ | Scalars: `Hash32`, `ShardId = u16`, `Amount = u128`, `SuiteId` → **`WireSuite`** (see D2) | Unit tests: each round-trips; `Hash32` refuses any length but 32 |
| **E3** ✅ | `Resource`; `ResourceCommitment = H_commit(Codec(Resource))`; `Nullifier = H_null(Codec(Resource) ‖ spender_binding)` | G2-T1/T2 over `Resource`; commitment and nullifier are fixed functions pinned by golden vectors; changing any one field changes both |
| **E4** ✅ | `TxWeight`, `LogicProof`, `TxBody`, `Transaction { body, witnesses }`; `TxId = H_tx(Codec(TxBody))`; witness signing over `Codec(TxBody)` under `huxplex-{network}:tx:v1` | **G2-T3**; a witness verifies under `tx:v1` and under no other context; `|nullifiers| == |consumed|` is **not** checked here (that is the STF, G3) |
| **E5** ✅ | `CausalStamp`, `BlockHeader`, `Block { header, body, qc }`; `BlockId = H_block(Codec(BlockHeader))` | G2-T1/T2 incl. an unsorted and a duplicate-key `vclock`, both refused as `NonCanonical` |
| **E6** ✅ | `VotePhase`, `Vote`, `QuorumCertificate`; vote signatures under the `block:{phase}:v1` context of the vote's own phase | G2-T1/T2; a `Prepare` vote's signature does not verify relabelled as `Commit` (the phase is in the signed bytes **and** selects the context); QC `signers`/`sigs` length mismatch refused at decode |
| **E7** ✅ | Gate tests over **every** type, and golden encodings | G2-T1…T4 below; one golden vector per top-level type, committed, decoded and re-encoded byte for byte |
| **E8** ✅ | `cargo-fuzz` targets — one per `Codec::decode`, wire types included — and a CI job running each for a bounded time | G2 exit: *fuzz target in CI*. The job runs on nightly in its own directory, so the workspace's stable pin is untouched; a seeded crash input proves the target reaches the decoder |
| **E9** ✅ | Freeze the layouts in the specs | Data-model §3 and consensus §3 rewritten from *shapes* to *layouts*, field by field, with the widths; open question #1 closed |

### Sequencing

E1 → E2 → E3 → E4 → (E5 ∥ E6) → E7 → E8 → E9. E1 first because three of the four hashes depend on
it, and a hash added after its first golden vector is a re-freeze. E7's golden vectors are
committed **per type as it lands**, not at the end — the freeze is the point.

## 🎯 Gate tests

| ID | Property | Over |
|---|---|---|
| **G2-T1** | `decode(encode(x)) == x` **and** `encode(decode(b)) == b` | every top-level consensus type, generated and golden |
| **G2-T2** | Non-canonical encodings refused: trailing bytes, overlong varints, every truncation, unregistered ids, unsorted / duplicate map keys, oversize | every top-level type |
| **G2-T3** | **`TxId` excludes witnesses** — mutate, add, remove or reorder witnesses: `TxId` unchanged. Mutate any body field: `TxId` changes | `Transaction` |
| **G2-T4** | 10⁶ random byte strings and 2×10⁴ mutations of valid encodings per type: never panic, never two distinct inputs decoding to one value | every decoder |

> **G2-T3 is the one most likely to be satisfied vacuously.** A test that flips a witness byte and
> sees `TxId` unchanged also passes if `TxId` hashes nothing at all. Its second half — every body
> field *does* move `TxId` — is what makes the first half mean something.

## Decisions needed before E3

The specs fix shapes, not these. Each is a protocol decision; recorded here so it is made once,
before a golden vector freezes it.

| # | Question | Proposed | Why |
|---|---|---|---|
| **D1** | Domain separation. Spec: `ResourceCommitment`, `TxId`, `BlockId` are bare `BLAKE3(Codec(x))`; only `Nullifier` has a tag | **Every** BLAKE3 use in BLAKE3's `derive_key` mode with its own context (`huxplex:commitment:v1`, `:nullifier:v1`, `:txid:v1`, `:blockid:v1`) | Without it, any byte string that is a valid encoding of two types has one hash in two roles. Cheap now; a re-hash of state later |
| **D2** | Descriptor width. Data-model §3 says `suite: SuiteId (u8)`; §1 rule 7 and ADR-0011 rule 3′ require the full `(role, version)` | **`WireSuite`**, as G2a did; spec §3/§4 corrected | The u8 is the pre-ADR-0018 shape; freezing it would recreate the migration trap ADR-0022 §3 names |
| **D3** | `proofs` vs `witnesses`. For signature logic (the v1 default) the proof *is* an ML-DSA signature, so a signature in `proofs` would be inside `TxId` | v1 `LogicProof = { Signature { witness: u16 } \| Program { bytes } }` — a signature proof **references** a witness by index; signatures live only in `witnesses` | Otherwise G2-T3 passes on `witnesses` while `TxId` still covers signatures through `proofs`, and pruning breaks |
| **D4** | `spender_binding` in `Nullifier` is undefined (HRM spec open question) | G2b takes it as an opaque `Hash32` argument; G3 defines what is bound | The encoding can be frozen without deciding the semantics; the hash input layout cannot change later |
| **D5** | Whose QC does `Block.qc` carry, and does `voter` / `signers` hold a transport `PeerId`? | `qc` certifies the **parent** (HotStuff-2 shape, ADR-0004); `voter` is a `ValidatorId = SHAKE-256(QuorumCert pk)[..32]`, not the transport `PeerId` | A transport `PeerId` derives from the `Transport` key; votes are signed by the `QuorumCert` key. Using the transport id repeats the DHT role/purpose drift (open item 1) in consensus |

## As built (2026-10-08)

| Task | Commit | Where | Note |
|---|---|---|---|
| E1 | `0773442` | `hux-crypto/src/hash/{blake3_256,domain}.rs`, `traits::Hasher` | module named `blake3_256` so the encapsulation rule can name the crate exactly; the injected-call check fails as it should. Built `pure` — no C, so nothing for G0-7 to pin. KAT: the BLAKE3 team's vectors (tag 1.8.2), both modes |
| E2–E7 | `228ce3e` | `hux-types/src/consensus/`, `tests/consensus_encoding.rs`, `tests/consensus/` | 20 tests; golden encodings for seven samples plus a pinned commitment, `TxId` and `BlockId` |
| E9 | `e652879` | data-model §3, consensus §3 | layouts, not shapes; the table of changes from the old shapes is in data-model §3 |
| E8 | this commit | `fuzz/` (own workspace, `nightly-2026-12-01`), `scripts/fuzz.sh`, CI job `fuzz` | eight targets, one per `impl Codec` — six consensus, two wire. Details below |

### E8 as built

**One property, defined once** (`fuzz/src/lib.rs`): no input panics, overflows or hangs a decoder
(ASan, debug assertions and overflow checks on), and every accepted input re-encodes to exactly
itself. The second half *is* G2-T4's "no two inputs decode to one value": `encode` is a function,
so two inputs that decode to the same value are the same bytes. Each target is one line naming its
type.

**Three additions beyond the plan's wording**, each because a fuzz job can otherwise be green
without proving anything:

1. **A canary, as the "seeded crash input".** Built with `--features canary`, the harness panics
   when a decoder *accepts* an input, naming the type (`HUX-FUZZ-CANARY[<type>]`).
   `scripts/fuzz.sh canary` requires every target to crash on its own golden vector **with its
   own type's name**. That proves reachability, correct wiring (a `Vote` decoder rejects a `Block`
   vector) and that a crash fails the step.
2. **`scripts/fuzz.sh check`, in the static-gates job.** Pure bash. It fails if an `impl Codec`
   has no target, if a target checks a type other than its row's, if a seed is missing, or if
   `fuzz/Cargo.lock` holds a shared package at a version the root `Cargo.lock` does not pin. Without
   that last rule, `fuzz/` (its own workspace, its own lockfile) could fuzz a `serde` or `postcard`
   no node runs. Only `hux-fuzz`, `libfuzzer-sys` and `arbitrary` may appear beyond the root's set.
3. **The seed corpus is the golden vectors**, hex-decoded at run time. There is one copy of each
   frozen encoding, and the corpus starts at the exact bytes the freeze pins. Discovered inputs
   persist through the CI cache and are not committed.

**Verified, not assumed**, 2026-12-15, `aarch64-apple-darwin`:

| Check | Result |
|---|---|
| `scripts/fuzz.sh run 20` | all 8 targets, 153 k–573 k executions each, no finding |
| Canary | all 9 golden vectors (8 targets; `Block` has two) crash with their own type's marker |
| Canary, mutated: `decode_vote` wired to `Block` | no crash, so the step fails |
| Canary, mutated: harness returns early | every target fails |
| **Harness, mutated: the re-encode comparison deleted from `from_canonical`** | **found within seconds** on `Resource` and `Vote`: a trailing byte accepted ("71 input bytes re-encode to 70") |
| `check`, mutated: 8 ways | new `impl Codec` with no target, target on the wrong type, missing seed, `[[bin]]` with no row, row with no `[[bin]]`, `serde` drift in the fuzz lockfile, an unreviewed package, a stale row: **each fails** |
| `check-primitive-encapsulation.sh` | now scans `fuzz/`; an injected `postcard::` call in a target **fails** it |

**The CI job** runs on `ubuntu-latest` (x86_64) only. The harness compiles on the matrix's other
legs, but libFuzzer findings are not architecture-specific in the way KATs are, and the decoders'
cross-architecture agreement is already pinned by the golden vectors on all three. It lints the
harness, runs the canary, then fuzzes each target for 60 s (`HUX_FUZZ_SECONDS`) and uploads any
reproducer as the `fuzz-artifacts` artifact. This is a smoke run per PR, not a campaign. Longer
runs are `scripts/fuzz.sh run <seconds>` locally.

**Two deviations from this plan's own text**, both recorded rather than silent:

1. **Rule 1 ("one private wire struct per type") is relaxed.** Types derive serde directly, with
   field adapters (`wire::suite`, `wire::signature(s)`) that encode exactly as the G2a `Wire*`
   newtypes. A private wire struct remains only where an invariant needs `try_from`
   (`LogicProof`, `VotePhase`, `QuorumCertificate`). One layout per type either way; half the code.
2. **D5's derivation is not implemented.** `ValidatorId = SHAKE-256(QuorumCert pk)[..32]` would
   change a validator's identity every time its hot key rotates — ADR-0014 rotates it every
   50,000 signatures or 7 days. The `Identity` key (long-lived, SLH-DSA) is the natural root,
   with registration binding the current `QuorumCert` key to it. Encoding-wise `ValidatorId` is 32
   opaque bytes either way, so the freeze does not depend on the answer. **Owner: protocol, at
   G6.**

Checks that live in `Deserialize`, so nesting cannot bypass them: the descriptor's role (a
relabelled transaction inside a block is refused), tag codes, QC signer order and count, map key
order (via the re-encode check). Mutation-checked: hashing witnesses into `TxId`, dropping the role
check, and dropping the signer-order check each fail their test.

## G2b exit

- [x] `Resource`, `Transaction`, `Block`/`BlockHeader`, `Vote`, `QuorumCertificate` encode
  through the one `Codec`, with golden vectors.
- [x] BLAKE3 behind `Hasher`, KAT-pinned, confined by the encapsulation check.
- [x] G2-T1…T4 green over every consensus type; **G2-T3 proven**, both halves.
- [x] A fuzz target in CI (G2 exit criterion, shared with G2a's decoders): the `fuzz` job (E8),
  green in run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559). The canary passed and 60 s per decoder found nothing.
- [x] Data-model §3 and consensus §3 state layouts, not shapes.
- [x] **Green in CI on the three-architecture matrix** (standing rule #1): run [49515471559](https://github.com/ArunBabu98/huxplex/actions/runs/49515471559),
  `x86_64` / `aarch64` / `arm64`, 300 · 0 · 59 on each. An earlier run on the pre-rebase commit
  (`d7a0d50`, run 49507523740) was green too, except `cargo-deny`, which failed on advisories
  that predate G2b. [#28 / ADR-0023](../adr/0023-toolchain-1-88-and-libp2p-0-57.md) fixed those.

**G2b is closed. G3 (HRM state) is unblocked.**
