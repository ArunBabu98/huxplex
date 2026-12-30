# Running a devnet

A devnet is a few Huxplex validators and their signers, each a process of its own, on one machine
(G7 · S8; [plan](../18-implementation-plan/09-g7-devnet.md) D9, D18, D19). It runs the whole
v1 chain:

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

To stop:

```bash
scripts/devnet.sh stop /tmp/hux
```

Nodes stop gracefully on SIGTERM. Signers need no graceful stop, because every vote is
durable before it is sent.

Node *i* listens on `HUX_DEVNET_PORT + i` (QUIC) and `HUX_DEVNET_PORT + 100 + i` (HTTP). The
default base port is 7100. Keep the devnet directory short: a Unix socket path holds about
104 bytes on macOS.

## What runs, and what holds which key

| Process | Command | Holds |
|---|---|---|
| a signer per validator | `hux-signer run` | its vote keys, in its log, behind an owner-only socket (D18) |
| a node per validator | `hux-node run --config v<i>/node.toml` | its transport seed; **no vote key** |

The master seeds stay in `offline/`, the devnet's stand-in for an offline machine (ADR-0014
rule 4, ADR-0027 §6). From a master seed the tools derive:

- the registration (`hux-node register`), signed with the identity key;
- each epoch's vote seed (`hux-node keys vote`), which `init` imports into the signer
  (`hux-signer import`) and deletes.

## A node's HTTP routes (loopback only)

| Route | Answer |
|---|---|
| `GET /status` | `key value` lines: `height`, `block`, `state_root`, `round`, `mempool`, `evidence`, `slashes`, `refused`, `unsigned`, `signer_unreachable`, `catching_up`, `catch_ups` |
| `POST /transactions` | the body is a transaction's canonical bytes: `200` and its id, or `422` and the refusal |
| `GET /metrics` | OpenMetrics text: signature costs, block bytes and checks, the burn, slashes and parameter changes, and the state's growth (`hux_state_resources`, `hux_state_nullifiers`, `hux_state_disk_bytes`) |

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
the node waits for its signer's answer.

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

It then checks that every ledger agrees and holds each payment exactly once. It needs
`target/debug/hux-signer`, which a workspace build makes, or `HUX_SIGNER` naming the binary.
