# 01 — Data Model & Encoding Specification

> Normative. Defines the canonical types every node serializes, hashes, and signs, and the rules
> that make those bytes **deterministic and non-malleable**. Justified by
> [ADR-0011](../adr/0011-canonical-serialization.md) (postcard + `Codec`),
> [ADR-0010](../adr/0010-hash-function-domains.md) (hashing), and
> [ADR-0003](../adr/0003-state-model-hrm.md) (HRM).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Status: 🟢 the `Codec` and the
> wire types (G2a, `crates/hux-types`, 2026-10-07); 🟢 the consensus types (G2b, closed in CI
> 2026-12-15); `Transaction.outputs` added at G3 · S1 (2026-12-15); 🟢 `tx_root` (§3.3) and
> `TxWeight` accounting (§3.4) built at G3 (`crates/hux-state`, green in CI, run [49619968402](https://github.com/ArunBabu98/huxplex/actions/runs/49619968402)); 🟢 `wasm_gas` as program
> gas, and `LogicProof` kind 3 reserved, at G4 (run [50278994305](https://github.com/ArunBabu98/huxplex/actions/runs/50278994305)); 🟢 the G6 types
> (§3.6: registrations, the chain spec, gossip, evidence, the block protocol) built at G6, each
> pinned by a golden vector (run [52368678398](https://github.com/ArunBabu98/huxplex/actions/runs/52368678398)); `ValidatorId` derived (§3);
> 🟢 `LogicProof` kind 4, `Evidence`, at G7 · S4 (`transaction_slash_v1.hex`, §3.2); 🟢 kind 5,
> `Quorum`, and the parameters resource at G7 · S5 (`transaction_parameters_v1.hex`, §3.1, §3.2).

## 1. Encoding rules (the determinism contract)

1. **Codec.** All consensus objects (anything hashed, signed, gossiped, or stored in state) MUST
   be encoded via the internal `Codec` trait, backed by **postcard** in suite v1. Application code
   MUST NOT call a serializer directly on a consensus object.
2. **Canonical decode.** Decoding MUST verify that re-encoding the decoded value reproduces the
   exact input bytes. Non-canonical encodings MUST be rejected (anti-malleability). 
3. **No floats.** Floating-point types MUST NOT appear in any consensus object.
4. **Fixed-width integers.** All integers are explicitly sized (`u8/u16/u32/u64/u128`); postcard
   varint encoding is used as defined by the library, and the width is part of the type.
5. **Deterministic collections.** Maps/sets MUST be encoded as length-prefixed sequences sorted by
   the canonical byte order of their keys. No hash-map iteration order may leak into bytes.
6. **Explicit optionals & enums.** `Option`/enum tags are encoded explicitly; `#[serde(flatten)]`,
   untagged enums, and aliasing that breaks 1:1 round-tripping are FORBIDDEN.
7. **Versioning.** Every top-level signed object begins with the **`(role, version)` descriptor**
   (ADR-0011 rule 3′, ADR-0018), inside the signed bytes. Decoders MUST reject an unknown role or
   suite version rather than guessing.
8. **Registry codes on the wire.** Every identifier (role, version, scheme, network) is encoded by
   its registry discriminant, never by a serde variant index — reordering an enum must not be
   able to change a byte.

## 2. Primitive types (exist in code, 🟢)

| Type | Definition | Encoding |
|---|---|---|
| `PublicKey` | `{ scheme, bytes }` | scheme tag + 1312-byte ML-DSA-44 key |
| `PrivateKey` | `{ scheme, bytes }` | never serialized to chain; local custody only |
| `Signature` | `{ scheme, bytes }` | scheme tag + 2420-byte ML-DSA-44 sig |
| `SignatureSchemeId` | enum `{ Dilithium2 = 1, SlhDsa128s = 2 }` | varint `u16` registry code; `0` never assigned |
| `AlgoSuite` | `{ role: SigRole, version: SuiteVersion }` | varint `u32` ‖ varint `u16` |
| `PeerId` | `[u8; 32]` | raw 32 bytes; hex display 64 lowercase chars |
| `GossipTopic` | newtype `String` | UTF-8 topic string (§ crypto spec §6.2) |
| `GossipMessage` | `{ suite, network, topic, payload, from, sig }` | canonical `Codec`, frozen at G2a — [wire spec §7](05-network-wire-protocol.md) |
| `DhtEntry` | `{ suite, network, key, value, seq, signer_pk, sig }` | canonical `Codec`, frozen at G2a — [wire spec §7](05-network-wire-protocol.md). Supersedes the hand-framed payload that replaced the forgeable `key‖value` ([ADR-0011](../adr/0011-canonical-serialization.md) rule 5′) |

## 3. Consensus types — frozen at G2b 🟢

✅ *Frozen 2026-10-08* in `crates/hux-types/src/consensus/`, through the one `Codec` (ADR-0022),
with golden encodings in `crates/hux-types/tests/consensus/`. **Field order is the byte layout**;
every width below is fixed (open question #1, closed). Integers are postcard varints of the
stated width; `[u8; 32]` is 32 raw bytes; `len ‖ …` is a varint count. Plan and decisions D1–D5:
[`18-implementation-plan/05-g2b-consensus-encoding.md`](../18-implementation-plan/05-g2b-consensus-encoding.md).

**Changes from the shapes this section used to give**, each a recorded decision:

| Shape said | Frozen as | Why |
|---|---|---|
| `suite: SuiteId` (u8) | `suite: (role: u32, version: u16)`, role **checked at decode** | rule 7; ADR-0011 rule 3′ — D2 |
| bare `BLAKE3-256(Codec(x))` | BLAKE3 `derive_key` mode, one registered domain per hash | one byte string, two types, two unrelated hashes — D1 |
| `proofs: [LogicProof]` beside `witnesses` | a signature proof **references** a witness by index | otherwise `TxId` covers signatures through `proofs` — D3 |
| `proposer: PeerId`, `voter: PeerId` | `ValidatorId` — 32 bytes, `SHAKE-256(identity_pk)[..32]` over the validator's SLH-DSA identity key (derived at G6, [04 §2.1](04-consensus-spec.md)) | a transport `PeerId` is the wrong key's identity — D5 |
| `vclock: Map<ShardId\|NodeId, u64>` | `BTreeMap<ShardId, u64>` | a single-shard v1 can populate a shard key; `NodeId` was undefined |
| `qc: QuorumCertificate` | `Option<QuorumCertificate>`, certifying the **parent** | genesis has no parent — D5. At G6 it is Tendermint's *LastCommit*: the parent's `Commit` QC, present from block 1 on, block 1 carrying the genesis certificate ([04 §3.1](04-consensus-spec.md), [ADR-0026](../adr/0026-g6-consensus-foundations.md)) |
| `created: [Resource]` (transaction-model) | `created` commitments in the body **and** `outputs: [Resource]` after the witnesses | the body stays commitment-only (shielding-ready); the ledger still gets what it must check and store — G3 · S1, [ADR-0024](../adr/0024-g3-ledger-foundations.md) §1 |

### 3.1 HRM Resource
```
Resource = suite: (role = Transaction, version)
         ‖ logic_ref: [u8; 32] ‖ label: [u8; 32] ‖ quantity: u128 ‖ data: len ‖ bytes
         ‖ nonce: u64 ‖ ephemeral: u8 (0 | 1)
ResourceCommitment = BLAKE3-derive_key("huxplex:commitment:v1", Codec(Resource))
Nullifier          = BLAKE3-derive_key("huxplex:nullifier:v1",  Codec(Resource) ‖ spender_binding: [u8; 32])
```
`spender_binding`'s meaning is the state transition's: in v1 a public per-network constant,
`H("huxplex:spender-binding:v1", network)` ([03 §3.1](03-hrm-state-transition.md), ADR-0024 §4).
Its position and width are fixed here (D4), so a shielded suite can replace it with a secret key
without changing the layout.

`logic_ref` names what controls the resource. In v1 it is one of five things
([03 §3](03-hrm-state-transition.md)): `SIGNATURE_LOGIC_V1`, the owner's key in `data`;
`CODE_LOGIC_V1`, for a **code resource**, whose `data` is a deployed HuxVM program and which is
never consumable; `STAKE_LOGIC_V1 = H("huxplex:builtin-logic:v1", "stake")`, for a validator's
**bond**, HUX whose `data` is `Codec(ValidatorId)`, created only at genesis and consumed only by
evidence (G7 · S4, [03 §3.3](03-hrm-state-transition.md)); `PARAMETERS_LOGIC_V1 =
H("huxplex:builtin-logic:v1", "parameters")`, for the chain's **parameters resource**, quantity
1 of `PARAMETERS_LABEL` whose `data` is `Codec(Parameters)`, allocated at genesis and renewed
only by a quorum of validators (G7 · S5, [03 §3.4](03-hrm-state-transition.md)); or a **program id**, the `ResourceCommitment` of a live code resource
([08 §9](08-huxvm.md), ADR-0025 §4). A program id is therefore content-addressed like every
commitment.

### 3.2 Transaction
```
TxBody      = suite: (role = Transaction, version)
            ‖ consumed: len ‖ [u8; 32]… ‖ nullifiers: len ‖ [u8; 32]…
            ‖ created: len ‖ [u8; 32]…  ‖ proofs: len ‖ LogicProof… ‖ weight: TxWeight
LogicProof  = kind: u8 ‖ witness: u16 ‖ program: len ‖ bytes
              kind 1 = Signature (program empty) · kind 2 = Program (witness 0) · 0 never
              kind 3 reserved for proof-verified logic, refused (ADR-0025 §5)
              kind 4 = Evidence (witness 0, program = Codec(Evidence)) (G7 · S4, ADR-0027 §3)
              kind 5 = Quorum (witness 0, program = Codec(Vec<ValidatorId>)) (G7 · S5, ADR-0027 §4)
Transaction = body: TxBody ‖ witnesses: len ‖ (scheme: u16 ‖ len ‖ sig)…
            ‖ outputs: len ‖ Resource…                                   // G3, ADR-0024 §1
TxId        = BLAKE3-derive_key("huxplex:txid:v1", Codec(TxBody))       // witnesses and outputs excluded
```
Each witness signs `Codec(TxBody)` under `huxplex-{network}:tx:v1`. Witnesses are outside both the
signed bytes and `TxId`, so they can be **pruned after finality** without changing transaction
identity — proven by **G2-T3** in both directions (no witness change moves `TxId`; every body
field does).

**`outputs` discloses the created resources** (G3 · S1, [ADR-0024](../adr/0024-g3-ledger-foundations.md)
§1). The body names them by commitment only, which cannot be balance-checked or spent later. A
decoder MUST refuse a transaction unless `|outputs| = |created|` and
`ResourceCommitment(outputs[i]) = created[i]` for every `i`, wherever the transaction is nested.
`outputs` lies outside `TxId` and the signed bytes without adding malleability, because a
commitment has one opening. Unlike witnesses, outputs are **not** prunable. Added 2026-12-15,
before anything was deployed: `transaction_v1` and `block_v1` were re-pinned by splicing the
section into the committed bytes; the pinned `TxId`, commitment and `BlockId` are unchanged.

**Evidence as a proof** (G7 · S4, [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)
§3). A slash carries its evidence as `LogicProof` kind 4 on the frozen proof layout: `witness` is
0 and `program` is the evidence's canonical encoding ([04 §3.2](04-consensus-spec.md)). A decoder
MUST refuse kind 4 with a non-zero witness, or with a `program` that does not decode, canonically
and entirely, as `Evidence`, so a slash has one encoding. The evidence lies inside the body, and
so inside `TxId`, signatures and all: deliberately, since the evidence *is* what the transaction
asserts, and its one encoding means it adds no malleability (D3's rule is that no *witness* is in
the body; evidence signatures are not the transaction's witnesses). Pinned by
`transaction_slash_v1.hex` and its `.txid`, a slash of a bond carrying `evidence_v1.hex`'s
double-sign; the frozen `transaction_v1` is unchanged.

**A quorum as a proof** (G7 · S5, [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)
§4). A parameter change carries its signers as `LogicProof` kind 5 on the same layout: `witness`
is 0 and `program` is the canonical encoding of the signers' `ValidatorId`s, a list of at most
`MAX_VALIDATORS`. Witness `i` is `signers[i]`'s signature; the witness index would say nothing
more, so a decoder MUST refuse kind 5 with a non-zero witness, or with a `program` that does not
decode, canonically and entirely, as such a list (bounded on its bytes, `3 + 32 ×
MAX_VALIDATORS`, before anything is decoded). Order, repeats and membership are not the wire's:
the state transition refuses each by name ([03 §2.1](03-hrm-state-transition.md) check 10). The
signers lie inside the body, so inside `TxId` and under every signature: none can be swapped.
Pinned by `transaction_parameters_v1.hex` and its `.txid`, a change signed by three validators;
signing is hedged, so the golden test rebuilds the body exactly and verifies the witnesses.

### 3.3 Block
```
BlockHeader = suite: (role = QuorumCert, version) ‖ height: u64 ‖ shard_id: u16
            ‖ parent: [u8; 32] ‖ state_root: [u8; 32] ‖ tx_root: [u8; 32]
            ‖ causal_stamp: CausalStamp ‖ proposer: [u8; 32] ‖ timestamp: u64
Block       = header ‖ body: len ‖ Transaction… ‖ qc: 0 | 1 ‖ QuorumCertificate
BlockId     = BLAKE3-derive_key("huxplex:blockid:v1", Codec(BlockHeader))
```
Block-phase signatures use the `block:{preprepare,prepare,commit}:v1` contexts
([04-consensus-spec](04-consensus-spec.md) §3, where `Vote` and `QuorumCertificate` are laid out).

The two roots, built at G3 ([plan](../18-implementation-plan/06-g3-hrm-state.md#decisions)
decisions D5 and D6):

```
tx_root    = binary Merkle over the body's TxIds, in block order           // D5
             leaf = BLAKE3-derive_key("huxplex:txroot:leaf:v1", TxId)
             node = BLAKE3-derive_key("huxplex:txroot:node:v1", left ‖ right)
             an odd last node is promoted, never duplicated; empty body → 0³²
state_root = BLAKE3-derive_key("huxplex:state-root:v1",
                               commitment_root ‖ nullifier_root)            // D6
```

`tx_root` commits to `TxId`s, so it covers each transaction's body and, through
`body.created`, its outputs, but not its witnesses: a header stays verifiable after they are
pruned. Promotion instead of duplication means no two bodies share a root (CVE-2012-2459). The
two roots under `state_root` are sparse Merkle sets over the CommitmentSet and the NullifierSet,
specified in [03 §1](03-hrm-state-transition.md). Code: `hux_types::consensus::tx_root`,
`hux_state::store::state_root_of`.

### 3.4 TxWeight (multi-dimensional capacity)
```
TxWeight = bytes: u32 ‖ inputs: u32 ‖ outputs: u32 ‖ wasm_gas: u64 ‖ causal_complexity: u32
scalar_weight = bytes*1 + inputs*10 + outputs*5 + wasm_gas*2 + causal_complexity*3
```
The coefficients are governance parameters; the *formula shape* is consensus-fixed. The values
above are the genesis coefficients (`WeightCoefficients::GENESIS`).

**Accounting (G3, decision D10; [03 §2.3](03-hrm-state-transition.md)).** A transaction's weight
is computed, and the declared `body.weight` MUST equal it:

```
bytes = len(Codec(Transaction))   inputs = |consumed|   outputs = |created|
wasm_gas = as declared if any proof is a program proof, else 0
causal_complexity = 0 (the frozen TxBody has no causal stamp)
```

**`wasm_gas` is program gas (G4 D8).** The field keeps its frozen name, but there is no Wasm:
it is the gas a transaction's HuxVM programs consume, under the gas schedule of
[08 §6](08-huxvm.md). It is the transaction's budget, shared by its program inputs in input
order, and after they have run the gas consumed MUST equal the declaration
([03 §2.1](03-hrm-state-transition.md) checks 5, 11 and 12). A transaction without a program
input declares 0. The devnet caps it at 1,000,000 per transaction and 10,000,000 per block.

Each dimension and the scalar weight (computed in `u128`) are capped per transaction and, summed
over the body, per block. The caps are `LedgerParams`, fixed at genesis in v1, with devnet values
in `LedgerParams::devnet` and in [03 §2.3](03-hrm-state-transition.md). Because `body.weight` is
signed and inside `TxId`, the recorded weight is honest research data, and pruning witnesses
cannot re-declare it.

### 3.5 CausalStamp
```
CausalStamp = vclock: len ‖ (shard: u16 ‖ counter: u64)…   // keys strictly ascending
            ‖ hlc: u64
```
A decoded vector clock with unsorted or repeated keys is refused as non-canonical (§1 rule 5).
A proposal whose stamp regresses is an invalid proposal: honest validators prevote `nil` on it,
and each records it locally; v1 slashes nothing ([04 §10](04-consensus-spec.md)).

### 3.6 The G6 consensus types

Built at G6 in `hux_types::consensus` (`validator.rs`, `message.rs`, `evidence.rs`). Each is
encoded through the `Codec` under the rules of §1, decoded canonically with a size bound, and
checked for shape at decode, so a malformed value never exists in memory. Their byte layouts and
the reason for each field are normative in [04-consensus-spec](04-consensus-spec.md), which this
section does not repeat:

| Type | Layout | Golden vector (`crates/hux-types/tests/consensus/`) |
|---|---|---|
| `ChainName` | [04 §2.3](04-consensus-spec.md) | inside `registration_v1.hex` |
| `ValidatorRegistration` | [04 §2.3](04-consensus-spec.md) | `registration_v1.hex` |
| `ChainSpec` | [04 §2.3](04-consensus-spec.md) | `chain_spec_v1.hex` |
| `ProposalEnvelope`, `ConsensusMessage` | [04 §3.2](04-consensus-spec.md) | `consensus_proposal_v1.hex`, `consensus_vote_v1.hex`, `consensus_evidence_v1.hex` |
| `Evidence` (`DoubleSign`; `CausalRegression`, G7) | [04 §3.2](04-consensus-spec.md) | `evidence_v1.hex`, `evidence_causal_regression_v1.hex` |
| `BlockRequest`, `BlockResponse` | [04 §3.2](04-consensus-spec.md) | `block_request_{get,committed}_v1.hex`, `block_response_{block,none,committed}_v1.hex` |

Kind codes in the tagged types are explicit and `0` is never a kind, as in `LogicProof`.

**The chain-spec id and marker.** `ChainSpecId = BLAKE3-derive_key("huxplex:chain-spec:v1",
Codec(ChainSpec))`. Genesis commits to it through one marker resource (§3.1) whose `logic_ref`
is `H("huxplex:builtin-logic:v1", "chain-spec")`, whose `label` is the id, with quantity 0, no
data and nonce 0. Its commitment enters the genesis `state_root`, so two specs give two genesis
`BlockId`s ([04 §2.3](04-consensus-spec.md)). No transaction can create or consume it.

**The HUX label** (G7 · S3; [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md) §2).
`HUX_LABEL = BLAKE3-derive_key("huxplex:label:v1", "HUX")` =
`9633bcc19e719496ef493c9214e29cfd208c1e4358faf5296f09e3bb56275914`, pinned in
`crates/hux-state/tests/fee.rs`. A resource's `label` field is unchanged; HUX is only the one
label check 9 lets fall, by a burn of at least the fee ([03 §2.1](03-hrm-state-transition.md)).

**The parameters resource** (G7 · S5; [ADR-0027](../adr/0027-g7-economy-and-devnet-foundations.md)
§4). `PARAMETERS_LOGIC_V1 = BLAKE3-derive_key("huxplex:builtin-logic:v1", "parameters")` =
`fee060fb7022e202161b3b19f8ac02403da18d68cc6e7a6fb0b6e9f6ee6c09dd`; `PARAMETERS_LABEL =
BLAKE3-derive_key("huxplex:label:v1", "parameters")` =
`799727b0927d03cc5e735223f85a60e8be0dcb35d80cf63f116a8e16e40d4872`. `Parameters = gas_price: u64
‖ min_bond: u128 ‖ block_limits: (bytes, inputs, outputs, wasm_gas, causal_complexity: u64,
scalar: u128)`, in that order. All three are pinned in `crates/hux-state/tests/parameters.rs`, the
layout by `tests/vectors/parameters_v1.hex` ([03 §3.4](03-hrm-state-transition.md)).

## 4. Common scalar types

| Name | Type | Notes |
|---|---|---|
| `Hash32` | `[u8; 32]` | BLAKE3-256 or SHAKE-256 output per domain (ADR-0010) |
| `SuiteId` | `u8` (varint) | algorithm-suite version (ADR-0002) |
| `ShardId` | `u16` | matches gossip topic shard id |
| `Bytes` | length-prefixed `Vec<u8>` | canonical postcard sequence |
| `Amount` | `u128` | no floats, ever |

## 5. Versioning & migration
- Each top-level object carries `suite: SuiteId`. A node MUST refuse objects with an unknown or
  unsupported suite id.
- Adding a field is a new object version (and likely a new `:vN` context for any signature over
  it). Removing/reordering fields is a breaking change requiring an RFC + ADR.
- The `Codec` trait isolates the wire format so the underlying library (postcard) can be replaced
  under agility without touching call sites.

---

### Open Questions
- ~~Final field ordering and exact integer widths for `Transaction`/`Block`~~ — **closed
  2026-10-08**: frozen in §3 at G2b.
- ~~Do nullifiers need a separate accumulator (sparse Merkle / Verkle) spec, or is the Jellyfish
  Merkle state sufficient?~~ **Answered at G3:** the NullifierSet has its own sparse Merkle set
  (Jellyfish-shaped, owned code, ADR-0024 §3), and `state_root` composes both roots (D6), so what
  is spent is authenticated too ([03 §1](03-hrm-state-transition.md)).
- Should `TxWeight` coefficients be in-state governance params from genesis, or compile-time
  constants for v1 devnet? **v1:** neither. They are `LedgerParams`, part of the genesis
  configuration and outside the state, the same on every node of a network. Moving them into
  state is the governance box of [06-v1-scope](06-v1-scope.md) §2.
