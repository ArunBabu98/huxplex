# Running a devnet

A devnet is a few Huxplex validators and their signers, each a process of its own, on one machine
(G7 · S8; [plan](../18-implementation-plan/09-g7-devnet.md) D9, D18, D19). Followers, full
nodes that do not vote, can join it while it runs (S10, D21). It runs the whole v1 chain:

- every validator bonded;
- the parameters in state, pricing gas at 1;
- a load key holding coins to spend.

## In four commands

```bash
cargo build -p hux-node -p hux-signer
scripts/devnet.sh init  /tmp/hux 4     # keys, registrations, genesis, signer logs, configurations
scripts/devnet.sh start /tmp/hux       # 4 signers, then 4 nodes; waits until each is ready
scripts/devnet.sh status /tmp/hux      # each node's height
```

Each node logs a status line every 10 s to `/tmp/hux/logs/node<i>.log`.

To send payments, post some of the load coins to the nodes:

```bash
target/debug/hux-node load --genesis /tmp/hux/chain/genesis.bin --network testnet \
  --key /tmp/hux/offline/load.seed --count 16 \
  --to 127.0.0.1:7200,127.0.0.1:7201,127.0.0.1:7202,127.0.0.1:7203
```

To crash a process and bring it back:

```bash
scripts/devnet.sh kill    /tmp/hux node 2     # SIGKILL
scripts/devnet.sh restart /tmp/hux node 2     # restarts from its files and catches up
scripts/devnet.sh kill    /tmp/hux signer 1   # its node keeps running; its votes wait
scripts/devnet.sh restart /tmp/hux signer 1
```

To join a follower while the devnet runs:

```bash
scripts/devnet.sh join /tmp/hux 0       # follower 0, from genesis
scripts/devnet.sh join /tmp/hux 1 2     # follower 1, from validator 2's certified snapshot
scripts/devnet.sh status /tmp/hux       # the nodes' heights, then the followers'
```

A follower's only bootstrap peer is validator 0. It finds the others by their validator records
in the DHT (below), so it keeps following if validator 0 goes down. It holds no mempool and
votes on nothing.

To stop:

```bash
scripts/devnet.sh stop /tmp/hux
```

`stop` stops the followers, then the nodes, then the signers. Nodes and followers stop
gracefully on SIGTERM. Signers need no graceful stop, because every vote is durable before it
is sent.

Node *i* listens on `HUX_DEVNET_PORT + i` (QUIC) and `HUX_DEVNET_PORT + 100 + i` (HTTP); follower
*k* on `HUX_DEVNET_PORT + 20 + k` and `HUX_DEVNET_PORT + 120 + k`. The default base port is 7100.
Keep the devnet directory short: a Unix socket path holds about 104 bytes on macOS.

## What runs, and what holds which key

| Process | Command | Holds |
|---|---|---|
| a signer per validator | `hux-signer run` | its vote keys, in its log, behind an owner-only socket (D18) |
| a node per validator | `hux-node run --config v<i>/node.toml` | its transport seed and its signed record; **no vote key** |
| a follower, per `join` | `hux-node run --config f<k>/node.toml` | its transport seed; no other key |

The master seeds stay in `offline/`, the devnet's stand-in for an offline machine (ADR-0014
rule 4, ADR-0027 §6). From a master seed the tools derive:

- the registration (`hux-node register`), signed with the identity key;
- each epoch's vote seed (`hux-node keys vote`), which `init` imports into the signer
  (`hux-signer import`) and deletes;
- the validator's record (`hux-node record`), signed with the `Transaction` key its
  registration binds.

## Validator records, and how a follower finds the validators

A validator's record names its node's `PeerId` and QUIC address. It is filed in the DHT under
`hux/validator/` and the validator's id, and signed with the validator's registered
`Transaction` key. That key never reaches the node, so `init` signs the record offline
(`v<i>/record.bin`), and the node publishes it once it has a peer, and again every minute.

Every node refuses, by name, a validator record:

- for an id that is not a validator's;
- signed by any key but the registered one;
- naming a peer other than the registered transport identity.

So no one else can file an address under a validator's name. A follower given one bootstrap
peer looks every validator's record up, dials it, and catches up from the validators it has
found, in turn. It checks each batch's certificates against the chain spec before applying any
block, and its own ledger checks each block. A validator that moves signs a new record; the
time in microseconds is its sequence number, so the newer record wins.

## A certified snapshot

A validator serves `GET /snapshot`: its ledger's state at its tip, and the tip's `Commit`
certificate, in one file. `join … I` fetches one from validator *I* and runs, offline:

```bash
hux-node restore --config f<k>/node.toml --snapshot f<k>/snapshot.bin
```

`restore` refuses a snapshot, and writes nothing, unless:

- its certificate verifies against the chain spec's validators;
- the certificate names the snapshot's block;
- its state holds the chain spec's marker;
- the state is its block's (G3's root check);
- the data directory is empty.

It restores only a follower's ledger: a validator's history starts at genesis. The restored
follower holds no block at or below the snapshot's, and follows from it.

## A node's HTTP routes (loopback only)

| Route | Answer |
|---|---|
| `GET /status` | `key value` lines: `role validator`, then `height`, `block`, `state_root`, `round`, `mempool`, `evidence`, `slashes`, `refused`, `unsigned`, `signer_unreachable`, `catching_up`, `catch_ups` |
| `POST /transactions` | the body is a transaction's canonical bytes: `200` and its id, or `422` and the refusal |
| `GET /metrics` | OpenMetrics text: signature costs, block bytes and checks, the burn, slashes and parameter changes, and the state's growth (`hux_state_resources`, `hux_state_nullifiers`, `hux_state_disk_bytes`) |
| `GET /snapshot` | a certified snapshot, its canonical bytes (`application/octet-stream`); `503` until the validator holds its tip's certificate (at genesis, or just after a restart) |

A follower serves the same routes. Its status is `role follower`, `height`, `block`,
`state_root`, `validators_found`, `catch_ups`, `catch_ups_applied` and `applied`. Its
`POST /transactions` and `GET /snapshot` answer `503`, saying why.

## The configuration file

`v<i>/node.toml`, written by `init` (reference: [`hux_node::config`](../../crates/hux-node/src/config/mod.rs)):

```toml
network = "testnet"
spec = "../chain/spec.bin"
genesis = "../chain/genesis.bin"
data = "data"
transport_seed = "transport.seed"
signer_socket = "../s0/signer.sock"
listen = "127.0.0.1:7100"
http = "127.0.0.1:7200"
bootstrap = ["<peer id hex>@127.0.0.1:7101", "<peer id hex>@127.0.0.1:7102"]
```

Relative paths are taken from the file's directory. Unknown keys are refused. The node finds
which validator it is from its transport seed. An optional `signer_timeout_ms` sets how long
the node waits for its signer's answer, and an optional `record` names its signed record.

A follower's file says `role = "follower"` and names no signer. `signer_socket`,
`signer_timeout_ms` and `record` are refused in it, by name. A file without `role` is a
validator's, and one that lost its `signer_socket` is refused rather than run as a follower.

The file is TOML, but only a strict subset of it
([`config::subset`](../../crates/hux-node/src/config/subset.rs)): one `key = value` per line,
values that are `"strings"` (with `\"` and `\\` the only escapes), plain decimal numbers, or
lists of strings on one line. Tables, dotted keys and other value types are refused, with
the line. Every file the node accepts is valid TOML.

## The test

`crates/hux-node/tests/devnet.rs` drives all of this as an operator would:

1. init and start;
2. post 16 payments;
3. crash a node and restart it;
4. crash a signer and restart it;
5. stop.

It then checks that every ledger agrees and holds each payment exactly once.

Two more tests join followers (S10):

- **G7-T2** joins one from genesis. It checks that the follower finds all four validators by
  their records, and keeps following after its only bootstrap validator is killed. Its ledger
  must agree with theirs from genesis.
- **G7-T3** restores one from a certified snapshot, then halts the chain. The follower must
  hold no block at or below the snapshot, and reach the validators' tip with their state root,
  live resources and spent nullifiers.

Each test runs on ports of its own, so they can run at once. They need
`target/debug/hux-signer`, which a workspace build makes, or `HUX_SIGNER` naming the binary.
