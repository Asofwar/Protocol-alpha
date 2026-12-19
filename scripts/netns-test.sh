#!/usr/bin/env bash
# End-to-end Linux network namespace test for Protocol Alpha (`ROADMAP.md` T-07).
# Requires root privileges (`sudo`) and `iproute2`. Not part of `cargo test`.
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

cleanup() {
    set +e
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
"$ALPHA_BIN" genpsk --output "$WORKDIR/shared.psk"
SRV_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli.key")"

cat > "$WORKDIR/srv.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/srv.key"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$CLI_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.2/32"]
keepalive = 25
EOF

cat > "$WORKDIR/cli.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli.key"
address = ["10.77.0.2/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$SRV_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.1/32"]
endpoint = "198.51.100.1:51820"
keepalive = 25
EOF

"$ALPHA_BIN" check-config "$WORKDIR/srv.toml"
"$ALPHA_BIN" check-config "$WORKDIR/cli.toml"

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-s &
SRV_PID=$!
sleep 0.5

ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli.toml" --interface alpha-c &
CLI_PID=$!
sleep 1.0

echo "Running ping through tunnel..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1

if command -v iperf3 >/dev/null 2>&1; then
    echo "Running iperf3 through tunnel..."
    ip netns exec "$NS_SRV" iperf3 -s -1 -B 10.77.0.1 &
    sleep 0.5
    ip netns exec "$NS_CLI" iperf3 -c 10.77.0.1 -t 5
fi

echo "netns-test.sh OK"
