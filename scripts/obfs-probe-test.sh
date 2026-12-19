#!/usr/bin/env bash
# Active probing and traffic obfuscation verification script (`ROADMAP.md` T-09).
# Requires root privileges (`sudo`), `iproute2`, `tcpdump`, and `python3`.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi

ALPHA_BIN="${ALPHA_BIN:-./target/debug/alpha}"
if [[ ! -x "$ALPHA_BIN" ]]; then
    echo "error: alpha binary not found at $ALPHA_BIN" >&2
    exit 1
fi

WORKDIR="$(mktemp -d /tmp/alpha-obfs-XXXXXX)"
NS_SRV="alpha-obfs-srv"
NS_CLI="alpha-obfs-cli"
SRV_PID=""
CAP_PID=""

cleanup() {
    set +e
    [[ -n "$CAP_PID" ]] && kill -TERM "$CAP_PID" 2>/dev/null || true
    [[ -n "$SRV_PID" ]] && kill -TERM "$SRV_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    ip netns del "$NS_SRV" 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-osrv type veth peer name veth-ocli
ip link set veth-osrv netns "$NS_SRV"
ip link set veth-ocli netns "$NS_CLI"

ip -n "$NS_SRV" addr add 198.51.100.1/24 dev veth-osrv
ip -n "$NS_SRV" link set veth-osrv up
ip -n "$NS_SRV" link set lo up

ip -n "$NS_CLI" addr add 198.51.100.2/24 dev veth-ocli
ip -n "$NS_CLI" link set veth-ocli up
ip -n "$NS_CLI" link set lo up

"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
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
allowed_ips = ["10.77.0.2/32"]
keepalive = 25
EOF

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-os &
SRV_PID=$!
sleep 0.5

# Record any replies sent from server port 51820 while probing.
ip netns exec "$NS_SRV" tcpdump -ni veth-osrv "udp src port 51820" -c 1 -w "$WORKDIR/replies.pcap" >/dev/null 2>&1 &
CAP_PID=$!
sleep 0.3

# Send 10,000 random UDP probes of varying lengths to the server.
ip netns exec "$NS_CLI" python3 - <<'PY'
import os, random, socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.01)
for _ in range(10_000):
    n = random.randint(0, 1450)
    sock.sendto(os.urandom(n), ("198.51.100.1", 51820))
sock.close()
PY

sleep 0.5
kill -TERM "$CAP_PID" 2>/dev/null || true
wait "$CAP_PID" 2>/dev/null || true
CAP_PID=""

COUNT="$(tcpdump -r "$WORKDIR/replies.pcap" 2>/dev/null | wc -l || echo 0)"
if [[ "$COUNT" -ne 0 ]]; then
    echo "FAIL: server replied to $COUNT probe packet(s)" >&2
    exit 1
fi
echo "obfs-probe-test.sh OK (0 replies to 10,000 random probes)"
