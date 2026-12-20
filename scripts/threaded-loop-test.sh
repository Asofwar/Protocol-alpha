#!/usr/bin/env bash
# End-to-end test of the client loop on OS threads (`client::run_threaded`,
# `ROADMAP.md` T-14.7, T-14.8) on a real Linux TUN device, in network
# namespaces. Windows and macOS run that loop, but their CI cannot create a
# TUN device; this runs the same loop and the same `client::InterruptibleTun`
# that macOS uses through `examples/portable_loop.rs`.
#
# Checks: ping, 16 MiB of random data each way arrive unchanged (SHA-256),
# and SIGTERM ends the client within STOP_LIMIT_MS with its interface
# removed. The limit is below the loop's 2 s wait for its threads, so a
# TUN read that the stop does not wake fails the test. Requires root,
# iproute2, ping and python3. Not part of `cargo test`; CI runs it in
# `.github/workflows/e2e.yml`.
#
#   cargo build --bin alpha --example portable_loop
#   sudo scripts/threaded-loop-test.sh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi

ALPHA_BIN="${ALPHA_BIN:-./target/debug/alpha}"
LOOP_BIN="${LOOP_BIN:-./target/debug/examples/portable_loop}"
for bin in "$ALPHA_BIN" "$LOOP_BIN"; do
    if [[ ! -x "$bin" ]]; then
        echo "error: $bin not found (run cargo build --bin alpha --example portable_loop)" >&2
        exit 1
    fi
done

MIB="${MIB:-16}"
STOP_LIMIT_MS=1500
WORKDIR="$(mktemp -d /tmp/alpha-threaded-XXXXXX)"
NS_SRV="alpha-thr-srv"
NS_CLI="alpha-thr-cli"
SRV_PID=""
CLI_PID=""

cleanup() {
    set +e
    [[ -n "$CLI_PID" ]] && kill -TERM "$CLI_PID" 2>/dev/null
    [[ -n "$SRV_PID" ]] && kill -TERM "$SRV_PID" 2>/dev/null
    wait 2>/dev/null
    ip netns del "$NS_CLI" 2>/dev/null
    ip netns del "$NS_SRV" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-thr-s type veth peer name veth-thr-c
ip link set veth-thr-s netns "$NS_SRV"
ip link set veth-thr-c netns "$NS_CLI"
ip -n "$NS_SRV" addr add 198.51.100.1/24 dev veth-thr-s
ip -n "$NS_SRV" link set veth-thr-s up
ip -n "$NS_SRV" link set lo up
ip -n "$NS_CLI" addr add 198.51.100.2/24 dev veth-thr-c
ip -n "$NS_CLI" link set veth-thr-c up
ip -n "$NS_CLI" link set lo up

umask 077
"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
"$ALPHA_BIN" genpsk --output "$WORKDIR/shared.psk"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/srv.pqkey"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/cli.pqkey"
SRV_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli.key")"
SRV_PQ_PUB="$("$ALPHA_BIN" pqpubkey < "$WORKDIR/srv.pqkey")"
CLI_PQ_PUB="$("$ALPHA_BIN" pqpubkey < "$WORKDIR/cli.pqkey")"

cat > "$WORKDIR/srv.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/srv.key"
pq_private_key_file = "$WORKDIR/srv.pqkey"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$CLI_PUB"
pq_public_key = "$CLI_PQ_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.2/32"]
EOF

cat > "$WORKDIR/cli.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli.key"
pq_private_key_file = "$WORKDIR/cli.pqkey"
address = ["10.77.0.2/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$SRV_PUB"
pq_public_key = "$SRV_PQ_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.1/32"]
endpoint = "198.51.100.1:51820"
keepalive = 25
EOF

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-ts &
SRV_PID=$!
sleep 0.5
ip netns exec "$NS_CLI" "$LOOP_BIN" up "$WORKDIR/cli.toml" --interface alpha-tc &
CLI_PID=$!
sleep 1.0

echo "Ping through the threaded client loop..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1

# Sends MIB MiB of random data over TCP and prints the SHA-256 on both ends.
# `serve` and `send` take the direction: `up` = client to server.
cat > "$WORKDIR/xfer.py" <<'EOF'
import hashlib, os, socket, sys
role, host, mib = sys.argv[1], sys.argv[2], int(sys.argv[3])
if role == "recv":
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, 5201)); srv.listen(1); srv.settimeout(30)
    conn, _ = srv.accept(); conn.settimeout(30)
    h = hashlib.sha256(); n = 0
    while True:
        b = conn.recv(1 << 16)
        if not b:
            break
        h.update(b); n += len(b)
    print(h.hexdigest(), n)
else:
    conn = socket.create_connection((host, 5201), timeout=30)
    h = hashlib.sha256(); n = 0
    for _ in range(mib * 16):
        b = os.urandom(1 << 16); h.update(b); n += len(b); conn.sendall(b)
    conn.close()
    print(h.hexdigest(), n)
EOF

transfer() {
    local name="$1" recv_ns="$2" recv_ip="$3" send_ns="$4"
    ip netns exec "$recv_ns" python3 -I "$WORKDIR/xfer.py" recv "$recv_ip" "$MIB" > "$WORKDIR/$name.recv" &
    local recv_pid=$!
    sleep 0.3
    ip netns exec "$send_ns" python3 -I "$WORKDIR/xfer.py" send "$recv_ip" "$MIB" > "$WORKDIR/$name.send"
    wait "$recv_pid"
    if ! cmp -s "$WORKDIR/$name.send" "$WORKDIR/$name.recv"; then
        echo "error: $name data changed in the tunnel: sent $(cat "$WORKDIR/$name.send"), got $(cat "$WORKDIR/$name.recv")" >&2
        exit 1
    fi
    echo "$name: $MIB MiB arrived unchanged"
}

transfer "client->server" "$NS_SRV" 10.77.0.1 "$NS_CLI"
transfer "server->client" "$NS_CLI" 10.77.0.2 "$NS_SRV"

echo "Stopping the client with SIGTERM..."
kill -TERM "$CLI_PID"
stop_start=$(date +%s%N)
stopped=0
for _ in $(seq 0 $((STOP_LIMIT_MS / 50))); do
    if ! kill -0 "$CLI_PID" 2>/dev/null; then
        stopped=1
        break
    fi
    sleep 0.05
done
if [[ "$stopped" -ne 1 ]]; then
    echo "error: the client did not stop within ${STOP_LIMIT_MS} ms" >&2
    exit 1
fi
echo "client stopped in $(( ($(date +%s%N) - stop_start) / 1000000 )) ms"
rc=0
wait "$CLI_PID" || rc=$?
CLI_PID=""
if [[ "$rc" -ne 0 ]]; then
    echo "error: the client exited with status $rc after SIGTERM" >&2
    exit 1
fi
if ip -n "$NS_CLI" link show alpha-tc >/dev/null 2>&1; then
    echo "error: the TUN interface is still there after the client stopped" >&2
    exit 1
fi

echo "threaded-loop-test.sh OK"
