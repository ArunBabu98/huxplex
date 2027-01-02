# 05 — Network Wire Protocol Specification

> Normative (🟢 implemented 2026-10-07: `crates/hux-network`). Defines the handshake, peer lifecycle,
> and gossip/DHT framing. Justified by [ADR-0012](../adr/0012-network-transport.md)
> (rust-libp2p/QUIC) and [ADR-0019](../adr/0019-transport-authentication.md) (native ML-DSA TLS
> certificates). Identifiers, topics, and contexts are from the
> [cryptography spec](02-cryptography-spec.md).
>
> **G6 (2026-12-26)** adds the consensus topic (§5), the block protocol (§5.2), connection
> replacement for a restarted peer (§3.1, D28 and D35) and an explicit node shutdown (§3.2, D33), all in
> `crates/hux-network` ([ADR-0026](../adr/0026-g6-consensus-foundations.md) §7, the
> [G6 plan](../18-implementation-plan/08-g6-qbft-consensus.md)).
>
> Keywords per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 1. Layers

```
L0  Identity     : ML-DSA-44 keypair -> PeerId = SHAKE-256(pk)[..32]      (🟢)
                   transport uses the `Transport` key purpose (ADR-0019)
L1  Transport    : QUIC (UDP) — quinn, behind libp2p's Transport trait     (🟢)
L2  Security     : TLS 1.3 (RFC 9001) — X25519MLKEM768 key agreement,
                   mutual auth with native ML-DSA-44 certificates,
                   ALPN huxplex/{network}/1                               (🟢)
L3  Discovery    : libp2p Kademlia DHT; records = signed DhtEntry         (🟢)
L4  Messaging    : libp2p GossipSub; per-message ML-DSA-44 signatures     (🟢)
Wire encoding    : canonical Codec (postcard), G2a — §7                    (🟢)
```

## 2. Handshake — TLS 1.3 over QUIC with native ML-DSA certificates

Per [ADR-0019](../adr/0019-transport-authentication.md). **There is no bespoke Huxplex
handshake.** QUIC's cryptographic handshake is TLS 1.3 (RFC 9001) and is not replaceable;
ML-DSA enters it natively as a certificate signature algorithm.

> *Revised 2026-09-22.* This section previously specified a custom four-flight
> ClientHello/ServerHello/Finished exchange with an ML-DSA transcript signature. That design is
> withdrawn — `draft-ietf-tls-mldsa` and rustls 0.23.44 (2026-09-07) make it unnecessary, and it
> required a classical key in the authentication path. See ADR-0019 for the full option
> analysis.

### 2.1 Key agreement
**`X25519MLKEM768`** hybrid, performed by the TLS stack. A peer offering only classical key
agreement MUST be rejected (G5-T1). Suite rotation is an agility-registry change
([ADR-0002](../adr/0002-cryptographic-parameter-set.md)).

### 2.2 Certificate — NORMATIVE

```
self-signed X.509 certificate
  SubjectPublicKeyInfo : ML-DSA-44 public key                (1,312 B)
  signatureAlgorithm   : id-ML-DSA-44  (2.16.840.1.101.3.4.3.17)
  self-signature       : ML-DSA-44                           (2,420 B)
TLS SignatureScheme    : mldsa44 = 0x0904
```

The certificate key is the node's **`Transport`-purpose** key,
`m/44'/931931'/4'/0'/{index}'` ([cryptography spec §4.1](02-cryptography-spec.md)) — **not** the
consensus hot key, because a TLS stack requires the raw private key and that would defeat the
remote-signer isolation of [ADR-0014](../adr/0014-validator-key-management.md) rule 3.

### 2.3 Verification — NORMATIVE

There is no CA, no trust store, no name checking, no revocation. Identity **is** the key.
A verifier MUST, in order:

1. Verify the certificate's ML-DSA-44 self-signature.
2. Compute `PeerId = SHAKE-256(SubjectPublicKeyInfo public key)[..32]`.
3. Require it to equal the `PeerId` the dialer intended to reach (for an inbound connection,
   record it as the peer's identity).
4. Abort the connection on any mismatch.

**Mutual authentication is mandatory.** The responder MUST send a `CertificateRequest`, and an
unauthenticated peer MUST NOT reach an application stream.

TLS's own `CertificateVerify` is an ML-DSA-44 signature over the handshake transcript, so peer
identity is bound to *this session* by a post-quantum signature. No additional application-level
binding step is needed or permitted.

### 2.4 Network separation via ALPN — NORMATIVE

ALPN is **`huxplex/{network}/1`** — `huxplex/mainnet/1`, `huxplex/testnet/1`. QUIC enforces ALPN
agreement, so a cross-network dial fails **before any Huxplex code executes**. This is the
transport-layer half of the §6 requirement.

### 2.5 Resumption

- 1-RTT session resumption is **enabled** — it omits the certificate, which is what makes the
  handshake cost acceptable in steady state on a long-lived validator mesh.
- **0-RTT early data is FORBIDDEN.** It reintroduces replay on the one path with no
  application-layer nonce to bind against.

### 2.6 Anti-amplification budget — NORMATIVE

RFC 9000 §8.1 caps the responder's pre-validation output at 3× bytes received.

**Measured on the wire** (G5-T6, 2026-10-07 — quinn 0.11, rustls 0.23.45, 4-byte connection IDs):

| Flight | Bytes |
|---|---|
| Client Initial (ClientHello + `X25519MLKEM768`), two datagrams **padded to 1,372 B** | **2,744** |
| **Budget (3×)** | **8,232** |
| Certificate (DER) | 3,839 |
| CertificateVerify (ML-DSA-44) | 2,420 |
| ServerHello, EncryptedExtensions, CertificateRequest, Finished, QUIC framing and AEAD | ≈ 1,700 |
| `NEW_CONNECTION_ID` packet quinn sends once it has 1-RTT keys (0.5-RTT) | ≈ 120 |
| **Responder output before address validation** | **≈ 8,075 – 8,085** — margin ≈ 150 B |

The initiator MUST pad its Initial so the responder's first flight stays within 3×. Padding is
preferred to QUIC Retry, which costs a round trip on every first contact.

> ⚠️ *Corrected 2026-10-07.* This table previously estimated ≈ 7,970 B against an ≈ 8,100 B budget
> (1,350-byte padding) — a ≈ 130 B margin. Measurement found ≈ 20 B, and briefly a deficit: the
> estimate omitted QUIC packet overhead and the 0.5-RTT `NEW_CONNECTION_ID` packet, and quinn sends
> a full datagram while *any* budget remains (quinn #1082). The parameters are now **1,372-byte
> Initial padding** — the largest UDP payload that fits a 1,420-byte IPv6 tunnel MTU — and
> **4-byte connection IDs**. Zero-length IDs would remove the 0.5-RTT packet but cannot
> demultiplex a node's simultaneous connections to one remote socket.

⚠️ **The margin is thin by design.** Anything added to the responder's first flight — a larger
parameter set, an extra certificate, an SLH-DSA identity proof (7,856 B alone) — breaks it.
Pinned by **G5-T6**.

### 2.7 Cross-protocol key separation

The `Transport` key and the protocol-signing keys are distinct purposes in one hierarchy, and
their signatures are further separated structurally: FIPS 204 encodes the context parameter's
length and bytes into the signed preimage, so a TLS `CertificateVerify` and a
`huxplex-{network}:…:v1` protocol signature have different preimages by construction. This MUST
be verified by test (**G5-T7**), never assumed. The exact context used by the TLS ML-DSA profile
is a conformance item to confirm against the published RFC.

## 3. Peer lifecycle (state machine)

```
        dial / inbound
  Disconnected ─────────► Connecting
                              │ QUIC established
                              ▼
                          Handshaking ── fail ──► Disconnected (backoff)
                              │ TLS mutual auth complete + PeerId match
                              ▼
                          Identified ── DHT publish (signed DhtEntry) ──►
                              │
                              ▼
                           Active ◄── gossip / kad traffic
                              │ misbehavior / timeout
                              ▼
                       Scored-down / Banned
```

- A peer MUST reach **Identified** (verified ML-DSA-44 identity ⇒ `PeerId`) before any
  application message from it is processed.
- **Peer scoring:** GossipSub peer scoring plus Huxplex penalties for invalid signatures,
  cross-context replay attempts, and spam. Score below a threshold ⇒ disconnect/ban with backoff.
  (Hostile-agent / spam mitigation, risk #6.)

### 3.1 A restarted peer's connections (G6, D28) — NORMATIVE

A crashed process sends no close, so its peers keep its connection open until QUIC's idle
timeout (30 s). GossipSub tells a peer its subscriptions once, on the **first** connection, so a
peer that restarts sooner would arrive on a second connection that never carries them, and
nothing it published would reach that peer. Three rules, in `node.rs`:

1. A connection established more than **`REPLACE_AFTER` = 5 s** after the oldest open connection
   to the same peer closes **every** connection to that peer.
2. If the oldest connection closes while younger ones remain, those are closed too: they never
   carried the subscriptions.
3. A connection to or from the peer that the per-peer limit (`MAX_CONNECTIONS_PER_PEER` = 2)
   refuses, while the node holds two connections to the peer and the oldest is older than
   `REPLACE_AFTER`, closes every connection to that peer as rule 1 does (D35). A peer that
   crashed holding two connections would otherwise be refused until both time out: a refused
   connection is never established, so rule 1 never sees it. An inbound refusal comes after
   authentication, so no one can make a node drop another peer's connections.

The peer is then found again as it was the first time (Kademlia's periodic bootstrap), and the
next connection is the first on both sides. Two connections born within 5 s of each other, a
simultaneous dial, both stay, as at G5. Each rule has its own test in
`crates/hux-network/tests/network.rs`, which fails without it.

### 3.2 Stopping a node (G6, D33) — NORMATIVE

A node runs until it is told to stop, **not** until its last handle is dropped.
`NodeHandle::shutdown` ends the node's driver whatever clones of the handle remain, and returns
once the swarm is dropped: its connections and socket are closed, a command in flight and every
later command is answered `Stopped`, and the event stream ends. A validator awaits it when it
stops or is aborted, so no old swarm speaks for its key after a restart. Without this, a task
still holding a handle (a body fetch waiting out its 30 s timeout) kept the old swarm alive under
the same `PeerId` as the restarted node. Test:
`d33_shutdown_stops_a_node_though_a_clone_of_its_handle_lives_on`.

## 4. Discovery (Kademlia DHT)
- Records are `DhtEntry { suite, network, key, value, seq, signer_pk, sig }` in the canonical wire
  encoding (§7), signed over the encoding of every field but `sig`, with context
  `huxplex-{network}:dht:entry:v1` (crypto spec §5). *(Until G2a the payload was the hand-framed
  `u64_be(len(key)) ‖ key ‖ u64_be(len(value)) ‖ value`; the codec's length prefixes now carry
  that property.)*
  > ⚠️ *Corrected 2026-09-23.* This previously specified the bare concatenation `key‖value`, which
  > does not encode where the key ends: `("abc","XY")` and `("ab","cXY")` sign identically. Since
  > the key decides routing, an attacker could re-split any observed record and republish the
  > publisher's signature **under a different key**, holding no private key — the exact opposite
  > of G5-T5. Framing is normative; implementations MUST NOT sign the bare concatenation.
- **Replay of a superseded record.** `seq` is signed. A node holding a record for a key MUST NOT
  replace it with one of lower `seq`, or of equal `seq` and different bytes; a lookup MUST return
  the highest-`seq` valid record it finds. Without this an old, genuinely signed record could be
  replayed over its successor forever (G5-T5 "nor replayed after expiry"). `seq` defaults to the
  publisher's clock in microseconds. *(Added 2026-10-08, before the G2a freeze closed in CI; the
  golden vector was re-cut.)*
- **Two kinds of record**, told apart by the key. *(Amended 2026-12-30, G7 · S10, plan D21: the
  validator record is added; the peer record is unchanged.)*
  - **A peer's record.** The DHT **key MUST be the signer's `PeerId`** — `SHAKE-256(signer_pk)[..32]`
    — and equal the record key; `value` is its dialable address(es). *(Tightened from SHOULD,
    2026-10-07: it is what stops a peer publishing under another's key — G5-T5.)*
  - **A validator's record.** The key is the 14 bytes `hux/validator/` followed by the
    validator's 32-byte `ValidatorId`. It MUST be signed by the `Transaction` key the validator's
    registration in the chain spec binds (ADR-0027 §6), and its `value` is the canonical encoding
    of `{ peer: [u8; 32], address: String }`: the validator's node's `PeerId`, which MUST be the
    registration's transport identity, and its socket address as text, in the one form Rust's
    `SocketAddr` prints; the whole value is at most 128 bytes. A node that does not know the validator set holds no
    validator record. The `Transaction` key never reaches the node, so the record is signed
    offline (`hux-node record`) and published by the node once it has a peer, and again every
    minute (the same signed bytes). A joining node needs one bootstrap peer and finds every
    validator by looking these records up.
- A node MUST validate a record before storing it **and** again before using one it fetched
  (prevents routing-table poisoning — **G5-T5**, against a live DHT): decode, the key it is stored
  or sought under, network, then by kind. A peer's: signature, key. A validator's: the validator
  set held, the id a member's, the signer its registered `Transaction` key, the signature, the
  address, the `PeerId` its registered transport identity. Each refusal is named
  (`hux_network::record::RecordRefusal`). Inbound records are filtered by the node, never stored
  by the DHT on its own; a peer that stores an invalid one with it is penalised
  (`InvalidRecord`).

## 5. Messaging (GossipSub)
- Topics per crypto spec §6.2: `huxplex/shard/{id}/blocks`, `huxplex/shard/{id}/mempool`,
  `huxplex/intents`, and **`huxplex/consensus`** (G6): proposal envelopes, votes and evidence,
  network-wide, signed under `huxplex-{network}:gossip:huxplex/consensus:v1`
  ([04 §9.1](04-consensus-spec.md)). A gossiped vote carries two ML-DSA signatures, its own and
  the envelope's; a consensus payload is at most 2 MiB.
- Every `GossipMessage` is ML-DSA-44–signed over its payload with
  `gossip_context(network, topic)`. Receivers MUST verify the signature against `from` and MUST
  recompute the context from the message's own `topic`/`network` (so topic/network tampering
  invalidates it).
- **Message-ID / dedup:** because each signature is 2420 B, the gossip layer MUST deduplicate by
  message id and MUST NOT re-sign on forward; validators sign once at origin. (PQ-bloat
  mitigation, risk #2.) The message id is **SHAKE-256 of the encoded envelope** — content
  addressed — and GossipSub runs *anonymous*: its own signing would need a libp2p key, and every
  envelope already carries an ML-DSA signature.
- **Validate before forward.** A message is decoded, bound to its topic and network, and
  verified *before* it is accepted or relayed; a refused message is never forwarded, and the
  delivering peer is penalised (§3). This is what bounds amplification (**G5-T3**).
- **Judged topics** (G6 plan D40). A valid envelope can carry a payload the network already
  carried, re-signed by whoever re-sends it, and only the application can tell. On a topic the
  application judges (`NodeConfig::judged_topics`; the validator judges `huxplex/consensus`
  and, from G7 · S11, `huxplex/shard/0/mempool`, forwarding only what its pool admits: G7 plan
  D23), a
  message whose envelope verifies is held unforwarded until the application answers: `Forward`
  relays it to the mesh, `Withhold` drops it and penalises no one. A message unanswered while in
  GossipSub's message cache is never forwarded, and one whose event the application could not
  take is withheld at once. Other topics are forwarded once the envelope verifies, as above.
- Max payload sizes per topic are governance parameters; the signing path already handles ≥64 KB
  payloads (tested).

### 5.1 GossipSub is not the only dissemination path — NORMATIVE

✅ *Decided 2026-09-22.* **This specification MUST NOT be read as fixing GossipSub as the
permanent transport for blocks and DAG batches.** Gossip lowers leader bandwidth at the cost of
hops, and hop count is what breaks a latency budget for large objects — a regime Huxplex enters
early because ML-DSA-44 signatures are 2,420 B. The 2026 state of the art for large single-source
objects is erasure-coded broadcast (ethp2p, RaptorCast, Turbine, Optimum P2P).

Requirements on implementations and on future revisions of this spec:

1. **Dissemination is selected per traffic shape, not globally.** GossipSub is normative for
   mempool, intents and control traffic, where its peer scoring and attack resilience are the
   reason it was chosen. Blocks and DAG batches are a separate path.
2. **v1/devnet MAY carry blocks over GossipSub** (the [v1 scope contract](06-v1-scope.md) permits
   it, and 3–5 nodes do not exercise the failure mode). Nothing above the transport may *assume*
   it.
3. **No consensus object's validity may depend on how it was disseminated.** A block MUST verify
   identically whether gossiped whole or reassembled from erasure-coded shards. Concretely: no
   gossip message-ID, topic, or hop metadata may enter a signed payload or a state transition.
4. ✅ *Built at G6* ([ADR-0026](../adr/0026-g6-consensus-foundations.md) §7). Consensus gossips
   a block's **header** in a `ProposalEnvelope`, and bodies move by request on the block protocol
   (§5.2), so no block crosses GossipSub whole and rule 3 holds: a block verifies the same
   however it arrived. Erasure-coded block broadcast remains future work, and `adr/0020-*` stays
   reserved for it. The `huxplex/shard/{id}/blocks` topic is defined but unused in v1.

### 5.2 The block protocol (G6) — NORMATIVE

**`/huxplex/{network}/block/1.0.0`**, on libp2p request-response, request timeout 30 s
(`crates/hux-network/src/block.rs`). The network is in the protocol name, as in ALPN (§2.4), so
two networks never exchange blocks. Requests and responses are the canonical `BlockRequest` and
`BlockResponse` of [04 §3.2](04-consensus-spec.md): `GetBlock` by `BlockId`, answered with the
block or nothing; `GetCommitted(from, max ≤ 64)`, answered with up to 64 consecutive committed
blocks, each with its `Commit` QC. Both are decoded canonically under their own bounds (64 B; a
maximal block, a maximal QC and 1 KiB). A node checks everything it receives against the header
it expects, or by `check_batch` for a batch, and a wrong answer costs the peer
`BadBlockResponse` (§3).

## 6. Network separation
`mainnet` and `testnet` are isolated at every signed layer: handshake, gossip, DHT, and tx/vote
contexts all embed the network name, so no message from one network can be replayed on the other.
This is a hard requirement, verified by cross-network rejection tests.

✅ *Closed 2026-09-22:* the last implementation site that hard-coded `mainnet` (`DhtEntry`) is
network-parameterized, and cross-network replay rejection is now tested for DHT entries as well
as gossip (`test_dht_entry_cross_network_replay_fails`). "or will embed" no longer applies to any
implemented type; see [cryptography spec §5](02-cryptography-spec.md) rule 2.

## 7. Wire encoding — NORMATIVE (G2a)

✅ *Frozen 2026-10-07* ([ADR-0022](../adr/0022-g2-split-wire-and-consensus-encoding.md)). Every
envelope is encoded through the canonical `Codec` (postcard; ADR-0011), decoded canonically
(decode, re-encode, reject on any difference), and laid out as **body ‖ signature**:

```text
GossipMessage = suite ‖ network ‖ topic   ‖ payload ‖ from      ‖ sig
DhtEntry      = suite ‖ network ‖ key     ‖ value   ‖ seq ‖ signer_pk ‖ sig
                └─────────── body: the bytes the signature covers ──┘

suite     = role: varint u32 ‖ version: varint u16         (ADR-0011 rule 3′: both axes)
network   = code: u8                                         (1 = mainnet, 2 = testnet; 0 never)
topic     = len ‖ UTF-8, canonical form only (crypto spec §6.2; no leading zeros, no sign)
payload, key, value = len ‖ bytes
seq                 = varint u64 — publisher's sequence number (DhtEntry only; added 2026-10-08)
from, signer_pk     = scheme: varint u16 ‖ len ‖ key   (len MUST equal the scheme's key size)
sig                 = scheme: varint u16 ‖ len ‖ sig   (len MUST equal the scheme's signature size)
```

- **The descriptor is first and is signed**, so a signature is bound to its role (**G1-T6**): a
  relabelled role is refused as role confusion, and the signature does not verify over the
  relabelled bytes.
- Every identifier is encoded by its **registry code**, never a serde variant index, and decoding
  fails closed on any unregistered value.
- An envelope over 4 MiB is refused by length before decoding.
- Golden encodings of both envelopes are committed (`crates/hux-network/tests/wire/`); a change
  that alters them is a network-breaking change.

---

### Open Questions
- Exact libp2p security-upgrade integration: implement the hybrid handshake as a custom
  `SecurityUpgrade`, or run it inside a Noise-XX-like pattern adapted for ML-KEM? (Security-
  critical; needs review + possibly an RFC. Note the ML-DSA authentication half is ours either
  way — upstream libp2p keeps authentication classical, so this is an integration choice, not an
  architecture one.)
- ~~QC/vote propagation: dedicated topic vs. direct validator mesh — and how does 2420 B × (2f+1)
  QC size affect topic sizing?~~ ✅ *Answered at G6* (plan D7, D24): one dedicated, network-wide
  topic, `huxplex/consensus`, carrying votes, proposal envelopes (header and proof-of-lock, at
  most 2 MiB; a 256-signer proof-of-lock is about 630 KB) and evidence. A QC travels inside the
  next block or a proof-of-lock, never on its own; G6-T5 meters the signature bytes. A direct
  validator mesh, and an aggregating `QuorumCert` scheme
  ([R-A1](../11-research/open-problems.md)), remain open for larger sets.
- Address privacy: should DHT values be encrypted to reduce network-topology surveillance?
- **Where does this handshake sit relative to QUIC's own TLS handshake**
  ([R-B12](../11-research/open-problems.md))? Replacing QUIC's crypto layer, or running
  application-level over a standard QUIC + rustls `X25519MLKEM768` connection? The second
  inherits the hybrid KEX from upstream but makes channel binding mandatory. QUIC's 3×
  anti-amplification limit binds only in the first case, and there the §2 first flight
  (`ServerHello` ≈ 2,500 B against a ~3,900 B budget) already fits — including at ML-DSA-65.
  ⏳ *Decision pending.*
