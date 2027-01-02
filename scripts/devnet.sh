#!/usr/bin/env bash
# Huxplex devnet launcher — G7 · S8, S10 (docs/18-implementation-plan/09-g7-devnet.md, D9, D19, D21).
#
#   scripts/devnet.sh init    DIR [N]          make a devnet of N validators (default 4) from nothing
#   scripts/devnet.sh start   DIR              start every signer, then every node; wait until ready
#   scripts/devnet.sh join    DIR K [I]        make follower K and start it: from genesis, or from a
#                                              certified snapshot of validator I
#   scripts/devnet.sh stop    DIR              stop every follower and node (SIGTERM), then every signer
#   scripts/devnet.sh kill    DIR node|signer|follower I    SIGKILL one process: a crash
#   scripts/devnet.sh restart DIR node|signer|follower I    start one process again, after a kill
#   scripts/devnet.sh status  DIR              each node's and follower's height, from its HTTP route
#
# The launcher is thin, by the owner's decision (D19): it lays out files and starts, stops, kills
# and restarts processes. Load and checks are Rust (`hux-node load`, crates/hux-node/tests/
# devnet.rs, and S13's soak), reading each node's `GET /status`.
#
# Environment:
#   HUX_NODE, HUX_SIGNER          the binaries (default: target/debug/hux-node, target/debug/hux-signer)
#   HUX_DEVNET_PORT               the first port (default 7100): node i listens on PORT+i (QUIC) and
#                                 serves HTTP on PORT+100+i, follower k on PORT+20+k and
#                                 PORT+120+k, all on 127.0.0.1
#   HUX_DEVNET_EPOCHS             vote keys per validator (default 4)
#   HUX_DEVNET_EPOCH_HEIGHTS      heights per vote-key epoch (default 100000)
#   HUX_DEVNET_COINS              load coins at genesis (default 256)
#
# What `init` lays out in DIR:
#
#   offline/v<i>/        validator i's master and transport seeds: the "offline machine" (ADR-0014)
#   offline/v<i>.reg     validator i's registration
#   offline/load.seed    the load key, owner of the genesis load coins
#   chain/               spec.bin and genesis.bin, every node's
#   v<i>/                validator i's node: node.toml, transport.seed, data/, signer.redb, registration,
#                        and record.bin, its record signed offline (D21), which the node publishes
#   s<i>/                validator i's signer socket directory (0700, made by hux-signer; kept short:
#                        a Unix socket path holds about 104 bytes on macOS)
#   logs/, run/          each process's log, and its pid while it runs
#
# The master seeds never leave offline/: each node gets its transport seed and its signed record,
# each signer the vote-key seeds of its epochs, imported and then deleted.
#
# What `join` lays out: f<k>/, follower k's node.toml (role = "follower"), transport.seed and
# data/. Its only bootstrap peer is validator 0; it finds the others by their records. With I, its
# ledger is first restored from validator I's `GET /snapshot` (`hux-node restore`, which verifies
# the snapshot's certificate against the chain spec), and it follows from there.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HUX_NODE="${HUX_NODE:-$ROOT/target/debug/hux-node}"
HUX_SIGNER="${HUX_SIGNER:-$ROOT/target/debug/hux-signer}"
PORT="${HUX_DEVNET_PORT:-7100}"
EPOCHS="${HUX_DEVNET_EPOCHS:-4}"
EPOCH_HEIGHTS="${HUX_DEVNET_EPOCH_HEIGHTS:-100000}"
COINS="${HUX_DEVNET_COINS:-256}"
NETWORK=testnet
CHAIN=devnet
READY_SECONDS=60
STOP_SECONDS=30

die() { printf 'devnet: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '4,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# The number of validators DIR was made with.
count() { cat "$1/run/count" 2>/dev/null || die "$1 is not a devnet (run init first)"; }

cmd_init() {
  local dir="$1" n="${2:-4}"
  [ -e "$dir/chain" ] && die "$dir already holds a devnet"
  [ -x "$HUX_NODE" ] || die "no hux-node at $HUX_NODE (cargo build -p hux-node)"
  [ -x "$HUX_SIGNER" ] || die "no hux-signer at $HUX_SIGNER (cargo build -p hux-signer)"
  mkdir -p "$dir/offline" "$dir/chain" "$dir/logs" "$dir/run"
  chmod 700 "$dir/offline"
  local i peers=() regs=()
  for ((i = 0; i < n; i++)); do
    local peer
    peer="$("$HUX_NODE" keys new --dir "$dir/offline/v$i")"
    peers+=("${peer#peer }")
    "$HUX_NODE" register --dir "$dir/offline/v$i" --network "$NETWORK" --chain "$CHAIN" \
      --epoch-heights "$EPOCH_HEIGHTS" --epochs "$EPOCHS" --out "$dir/offline/v$i.reg" > /dev/null
    regs+=("$dir/offline/v$i.reg")
  done
  "$HUX_NODE" keys load --out "$dir/offline/load.seed"
  "$HUX_NODE" genesis --network "$NETWORK" --chain "$CHAIN" --epoch-heights "$EPOCH_HEIGHTS" \
    --registrations "$(IFS=,; echo "${regs[*]}")" --load-key "$dir/offline/load.seed" \
    --coins "$COINS" --out "$dir/chain" > /dev/null

  for ((i = 0; i < n; i++)); do
    local node="$dir/v$i"
    mkdir -p "$node"
    chmod 700 "$node"
    cp "$dir/offline/v$i/transport.seed" "$node/transport.seed"
    cp "$dir/offline/v$i.reg" "$node/registration.bin"
    # Its record, signed here with the Transaction key that never reaches the node (D21).
    "$HUX_NODE" record --dir "$dir/offline/v$i" --network "$NETWORK" \
      --address "127.0.0.1:$((PORT + i))" --out "$node/record.bin" > /dev/null
    # The signer's vote keys: each epoch's seed made offline, imported, deleted.
    local epoch
    for ((epoch = 0; epoch < EPOCHS; epoch++)); do
      local seed="$dir/offline/v$i.epoch$epoch.seed"
      "$HUX_NODE" keys vote --dir "$dir/offline/v$i" --epoch "$epoch" --out "$seed"
      "$HUX_SIGNER" import --log "$node/signer.redb" --network "$NETWORK" \
        --registration "$node/registration.bin" --epoch "$epoch" --seed "$seed" > /dev/null
      rm -f "$seed"
    done
    local j bootstrap=""
    for ((j = 0; j < n; j++)); do
      [ "$j" -eq "$i" ] && continue
      bootstrap+="${bootstrap:+, }\"${peers[$j]}@127.0.0.1:$((PORT + j))\""
    done
    cat > "$node/node.toml" <<EOF
network = "$NETWORK"
spec = "../chain/spec.bin"
genesis = "../chain/genesis.bin"
data = "data"
transport_seed = "transport.seed"
signer_socket = "../s$i/signer.sock"
listen = "127.0.0.1:$((PORT + i))"
http = "127.0.0.1:$((PORT + 100 + i))"
bootstrap = [$bootstrap]
record = "record.bin"
EOF
  done
  echo "$n" > "$dir/run/count"
  echo "$PORT" > "$dir/run/port"
  printf 'devnet: %s validators in %s\n' "$n" "$dir"
}

# Waits until a process just started says `ready` in its log, after byte `offset` (an earlier
# run's lines are above it), or fails with the log's tail.
wait_ready() {
  local log="$1" pid="$2" offset="$3" name="$4" waited=0
  until tail -c "+$((offset + 1))" "$log" 2>/dev/null | grep -q '^ready'; do
    kill -0 "$pid" 2>/dev/null || { tail -20 "$log" >&2; die "$name exited before it was ready"; }
    [ "$waited" -ge $((READY_SECONDS * 10)) ] && { tail -20 "$log" >&2; die "$name not ready in ${READY_SECONDS}s"; }
    sleep 0.1
    waited=$((waited + 1))
  done
}

start_one() {
  local dir="$1" what="$2" i="$3" log pid offset
  log="$dir/logs/$what$i.log"
  if [ -f "$dir/run/$what$i.pid" ] && kill -0 "$(cat "$dir/run/$what$i.pid")" 2>/dev/null; then
    die "$what $i is running"
  fi
  touch "$log"
  offset="$(wc -c < "$log" | tr -d ' ')"
  case "$what" in
    signer)
      "$HUX_SIGNER" run --log "$dir/v$i/signer.redb" --network "$NETWORK" \
        --registration "$dir/v$i/registration.bin" --socket-dir "$dir/s$i" >> "$log" 2>&1 &
      ;;
    node)
      "$HUX_NODE" run --config "$dir/v$i/node.toml" >> "$log" 2>&1 &
      ;;
    follower)
      "$HUX_NODE" run --config "$dir/f$i/node.toml" >> "$log" 2>&1 &
      ;;
    *) usage ;;
  esac
  pid=$!
  echo "$pid" > "$dir/run/$what$i.pid"
  wait_ready "$log" "$pid" "$offset" "$what $i"
}

cmd_start() {
  local dir="$1" n i
  n="$(count "$dir")"
  for ((i = 0; i < n; i++)); do start_one "$dir" signer "$i"; done
  for ((i = 0; i < n; i++)); do start_one "$dir" node "$i"; done
  printf 'devnet: %s nodes and %s signers running\n' "$n" "$n"
}

cmd_join() {
  local dir="$1" k="$2" from="${3:-}" n port node peer0
  n="$(count "$dir")"
  port="$(cat "$dir/run/port")"
  node="$dir/f$k"
  { [[ "$k" =~ ^[0-9]+$ ]] && [ "$k" -lt 20 ]; } || die "follower K is 0 to 19"
  [ -z "$from" ] || { [[ "$from" =~ ^[0-9]+$ ]] && [ "$from" -lt "$n" ]; } || die "no validator $from"
  [ -e "$node" ] && die "follower $k already exists"
  # A follower needs a transport seed only; `keys new` makes it beside an unused master seed.
  "$HUX_NODE" keys new --dir "$dir/offline/f$k" > /dev/null
  peer0="$("$HUX_NODE" keys peer --dir "$dir/offline/v0")"
  mkdir -p "$node"
  chmod 700 "$node"
  cp "$dir/offline/f$k/transport.seed" "$node/transport.seed"
  cat > "$node/node.toml" <<EOF
role = "follower"
network = "$NETWORK"
spec = "../chain/spec.bin"
genesis = "../chain/genesis.bin"
data = "data"
transport_seed = "transport.seed"
listen = "127.0.0.1:$((port + 20 + k))"
http = "127.0.0.1:$((port + 120 + k))"
bootstrap = ["$peer0@127.0.0.1:$port"]
EOF
  if [ -n "$from" ]; then
    # Fetched over loopback and trusted for nothing: `restore` verifies it.
    curl -fsS --max-time 120 -o "$node/snapshot.bin" "http://127.0.0.1:$((port + 100 + from))/snapshot" \
      || die "validator $from served no snapshot"
    "$HUX_NODE" restore --config "$node/node.toml" --snapshot "$node/snapshot.bin" >&2
  fi
  start_one "$dir" follower "$k"
  printf 'devnet: follower %s running\n' "$k"
}

# The followers DIR holds, by index.
followers() {
  local f
  for f in "$1"/f*/; do
    [ -d "$f" ] || continue
    f="${f%/}"
    echo "${f##*/f}"
  done
}

# Sends `signal` to one process and waits for it to exit.
stop_one() {
  local dir="$1" what="$2" i="$3" signal="$4" pidfile pid waited=0
  pidfile="$dir/run/$what$i.pid"
  [ -f "$pidfile" ] || return 0
  pid="$(cat "$pidfile")"
  kill "-$signal" "$pid" 2>/dev/null || true
  while kill -0 "$pid" 2>/dev/null; do
    [ "$waited" -ge $((STOP_SECONDS * 10)) ] && die "$what $i (pid $pid) did not stop"
    sleep 0.1
    waited=$((waited + 1))
  done
  rm -f "$pidfile"
}

cmd_stop() {
  local dir="$1" n i
  n="$(count "$dir")"
  for i in $(followers "$dir"); do stop_one "$dir" follower "$i" TERM; done
  for ((i = 0; i < n; i++)); do stop_one "$dir" node "$i" TERM; done
  # A signer needs no graceful stop: every vote is durable before it is sent.
  for ((i = 0; i < n; i++)); do stop_one "$dir" signer "$i" TERM; done
  printf 'devnet: stopped\n'
}

cmd_kill() { stop_one "$1" "$2" "$3" KILL; }
cmd_restart() { start_one "$1" "$2" "$3"; }

cmd_status() {
  local dir="$1" n i port
  n="$(count "$dir")"
  port="$(cat "$dir/run/port")"
  for ((i = 0; i < n; i++)); do
    local height
    # A node that is down fails curl; that is an answer here, not an error.
    height="$( (curl -s --max-time 2 "http://127.0.0.1:$((port + 100 + i))/status" || true) | sed -n 's/^height //p')"
    printf 'node %s: %s\n' "$i" "${height:-down}"
  done
  for i in $(followers "$dir"); do
    local height
    height="$( (curl -s --max-time 2 "http://127.0.0.1:$((port + 120 + i))/status" || true) | sed -n 's/^height //p')"
    printf 'follower %s: %s\n' "$i" "${height:-down}"
  done
}

[ $# -ge 2 ] || usage
command="$1"
shift
case "$command" in
  init) cmd_init "$@" ;;
  start) cmd_start "$1" ;;
  join) { [ $# -eq 2 ] || [ $# -eq 3 ]; } || usage; cmd_join "$@" ;;
  stop) cmd_stop "$1" ;;
  kill) [ $# -eq 3 ] || usage; cmd_kill "$@" ;;
  restart) [ $# -eq 3 ] || usage; cmd_restart "$@" ;;
  status) cmd_status "$1" ;;
  *) usage ;;
esac
