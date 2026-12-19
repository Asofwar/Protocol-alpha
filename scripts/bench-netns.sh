#!/usr/bin/env bash
# Throughput and latency of Protocol Alpha vs wireguard-go in network
# namespaces (`ROADMAP.md` T-10). Requires root, iproute2, iperf3, wg
# (wireguard-tools) and a wireguard-go binary. Not part of `cargo test`.
#
# Usage: sudo ALPHA_BIN=./target/release/alpha WG_GO_BIN=wireguard-go \
#            [IPERF_ARGS="-P 4"] scripts/bench-netns.sh [seconds]
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi

DURATION="${1:-10}"
ALPHA_BIN="${ALPHA_BIN:-./target/release/alpha}"
WG_GO_BIN="${WG_GO_BIN:-wireguard-go}"
MTU=1380
for bin in "$ALPHA_BIN" iperf3 ping ip; do
    command -v "$bin" >/dev/null 2>&1 || { echo "error: $bin not found" >&2; exit 1; }
done

WORKDIR="$(mktemp -d /tmp/alpha-bench-XXXXXX)"
NS_SRV="bench-srv"
NS_CLI="bench-cli"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
    wait 2>/dev/null
    ip netns del "$NS_CLI" 2>/dev/null
    ip netns del "$NS_SRV" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-bs type veth peer name veth-bc
ip link set veth-bs netns "$NS_SRV"
ip link set veth-bc netns "$NS_CLI"
ip -n "$NS_SRV" addr add 198.51.100.1/24 dev veth-bs
ip -n "$NS_CLI" addr add 198.51.100.2/24 dev veth-bc
for ns in "$NS_SRV" "$NS_CLI"; do
    ip -n "$ns" link set lo up
done
ip -n "$NS_SRV" link set veth-bs up
ip -n "$NS_CLI" link set veth-bc up

# measure <label> <server tunnel ip>
measure() {
    local label="$1" dst="$2" gbps rtt
    ip netns exec "$NS_SRV" iperf3 -s -1 -B "$dst" >/dev/null 2>&1 &
    PIDS+=($!)
    sleep 0.5
    gbps="$(ip netns exec "$NS_CLI" iperf3 -c "$dst" -t "$DURATION" ${IPERF_ARGS:-} -J |
        python3 -c 'import json, sys
end = json.load(sys.stdin)["end"]
gbps = end["sum_received"]["bits_per_second"] / 1e9
retr = end["sum_sent"].get("retransmits", 0)
print("%.3f Gbit/s, %d retransmits" % (gbps, retr))')"
    rtt="$(ip netns exec "$NS_CLI" ping -q -c 50 -i 0.02 "$dst" |
        awk -F'/' '/^rtt|^round-trip/ {print $5}')"
    printf '%-14s throughput %s, avg RTT %s ms\n' "$label" "$gbps" "$rtt"
}

# Baseline: plain veth without any tunnel.
measure "veth (raw)" 198.51.100.1

# Protocol Alpha.
"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
SRV_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli.key")"
cat > "$WORKDIR/srv.toml" <<CFG
[interface]
private_key_file = "$WORKDIR/srv.key"
listen_port = 51820
address = ["10.77.0.1/24"]
mtu = $MTU

[[peer]]
public_key = "$CLI_PUB"
allowed_ips = ["10.77.0.2/32"]
CFG
cat > "$WORKDIR/cli.toml" <<CFG
[interface]
private_key_file = "$WORKDIR/cli.key"
address = ["10.77.0.2/32"]
mtu = $MTU

[[peer]]
public_key = "$SRV_PUB"
allowed_ips = ["10.77.0.1/32"]
endpoint = "198.51.100.1:51820"
keepalive = 25
CFG
ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-bs >/dev/null 2>&1 &
PIDS+=($!)
sleep 0.5
ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli.toml" --interface alpha-bc >/dev/null 2>&1 &
PIDS+=($!)
sleep 1
ip netns exec "$NS_CLI" ping -c 2 -W 2 10.77.0.1 >/dev/null
measure "protocol-alpha" 10.77.0.1

# wireguard-go with the same MTU.
if command -v "$WG_GO_BIN" >/dev/null 2>&1 && command -v wg >/dev/null 2>&1; then
    wg genkey > "$WORKDIR/wg-srv.key"
    wg genkey > "$WORKDIR/wg-cli.key"
    WG_SRV_PUB="$(wg pubkey < "$WORKDIR/wg-srv.key")"
    WG_CLI_PUB="$(wg pubkey < "$WORKDIR/wg-cli.key")"
    ip netns exec "$NS_SRV" env WG_PROCESS_FOREGROUND=1 "$WG_GO_BIN" wg-bs >/dev/null 2>&1 &
    PIDS+=($!)
    ip netns exec "$NS_CLI" env WG_PROCESS_FOREGROUND=1 "$WG_GO_BIN" wg-bc >/dev/null 2>&1 &
    PIDS+=($!)
    sleep 1
    ip netns exec "$NS_SRV" wg set wg-bs listen-port 51821 private-key "$WORKDIR/wg-srv.key" \
        peer "$WG_CLI_PUB" allowed-ips 10.78.0.2/32
    ip netns exec "$NS_CLI" wg set wg-bc private-key "$WORKDIR/wg-cli.key" \
        peer "$WG_SRV_PUB" allowed-ips 10.78.0.1/32 endpoint 198.51.100.1:51821
    ip -n "$NS_SRV" addr add 10.78.0.1/24 dev wg-bs
    ip -n "$NS_CLI" addr add 10.78.0.2/24 dev wg-bc
    ip -n "$NS_SRV" link set wg-bs mtu "$MTU" up
    ip -n "$NS_CLI" link set wg-bc mtu "$MTU" up
    ip netns exec "$NS_CLI" ping -c 2 -W 2 10.78.0.1 >/dev/null
    measure "wireguard-go" 10.78.0.1
else
    echo "wireguard-go or wg not found, skipping comparison" >&2
fi
