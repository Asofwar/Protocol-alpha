#!/usr/bin/env bash
# End-to-end Linux network namespace test for Protocol Alpha (`ROADMAP.md` T-07, T-18).
# Requires root privileges (`sudo`) and `iproute2`. Not part of `cargo test`.
#
# The server has an ML-KEM key. The first client is post-quantum (handshake
# v0.2, `SPEC.md` §4.7); after it, a classic client without ML-KEM keys
# (v0.1) connects to the same server.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi

ALPHA_BIN="${ALPHA_BIN:-./target/debug/alpha}"
if [[ ! -x "$ALPHA_BIN" ]]; then
    echo "error: alpha binary not found at $ALPHA_BIN (run cargo build --bin alpha first)" >&2
    exit 1
fi

WORKDIR="$(mktemp -d /tmp/alpha-netns-XXXXXX)"
NS_SRV="alpha-srv"
NS_CLI="alpha-cli"
SRV_PID=""
CLI_PID=""
CLI2_PID=""

cleanup() {
    set +e
    [[ -n "$CLI2_PID" ]] && kill -TERM "$CLI2_PID" 2>/dev/null || true
    [[ -n "$CLI_PID" ]] && kill -TERM "$CLI_PID" 2>/dev/null || true
    [[ -n "$SRV_PID" ]] && kill -TERM "$SRV_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    ip netns del "$NS_SRV" 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# Create namespaces and veth link.
ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-srv type veth peer name veth-cli
ip link set veth-srv netns "$NS_SRV"
ip link set veth-cli netns "$NS_CLI"

ip -n "$NS_SRV" addr add 198.51.100.1/24 dev veth-srv
ip -n "$NS_SRV" link set veth-srv up
ip -n "$NS_SRV" link set lo up

ip -n "$NS_CLI" addr add 198.51.100.2/24 dev veth-cli
ip -n "$NS_CLI" link set veth-cli up
ip -n "$NS_CLI" link set lo up

# Generate keys.
"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli2.key"
"$ALPHA_BIN" genpsk --output "$WORKDIR/shared.psk"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/srv.pqkey"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/cli.pqkey"
SRV_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli.key")"
CLI2_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli2.key")"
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

# Post-quantum client: v0.1 from this key is refused (SPEC.md §4.7.4).
[[peer]]
public_key = "$CLI_PUB"
pq_public_key = "$CLI_PQ_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.2/32"]
keepalive = 25

# Classic client without ML-KEM keys.
[[peer]]
public_key = "$CLI2_PUB"
allowed_ips = ["10.77.0.3/32"]
keepalive = 25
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

cat > "$WORKDIR/cli2.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli2.key"
address = ["10.77.0.3/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$SRV_PUB"
allowed_ips = ["10.77.0.1/32"]
endpoint = "198.51.100.1:51820"
keepalive = 25
EOF

"$ALPHA_BIN" check-config "$WORKDIR/srv.toml"
"$ALPHA_BIN" check-config "$WORKDIR/cli.toml"
"$ALPHA_BIN" check-config "$WORKDIR/cli2.toml"

# A peer ML-KEM key without an own one is a config error (SPEC.md §4.7.4).
grep -v '^pq_private_key_file' "$WORKDIR/cli.toml" > "$WORKDIR/cli-bad.toml"
if "$ALPHA_BIN" check-config "$WORKDIR/cli-bad.toml" 2>/dev/null; then
    echo "error: check-config accepted pq_public_key without pq_private_key_file" >&2
    exit 1
fi

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-s &
SRV_PID=$!
sleep 0.5

ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli.toml" --interface alpha-c &
CLI_PID=$!
sleep 1.0

echo "Running ping through the post-quantum tunnel (handshake v0.2)..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1

if command -v iperf3 >/dev/null 2>&1; then
    echo "Running iperf3 through tunnel..."
    ip netns exec "$NS_SRV" iperf3 -s -1 -B 10.77.0.1 &
    sleep 0.5
    ip netns exec "$NS_CLI" iperf3 -c 10.77.0.1 -t 5
fi

# The classic client (v0.1) on the same server, from the same namespace.
kill -TERM "$CLI_PID"
wait "$CLI_PID" 2>/dev/null || true
CLI_PID=""
ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli2.toml" --interface alpha-c2 &
CLI2_PID=$!
sleep 1.0

echo "Running ping through the classic tunnel (handshake v0.1)..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1

echo "netns-test.sh OK"
