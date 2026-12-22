#!/usr/bin/env bash
# End-to-end Linux network namespace test for Protocol Alpha (`ROADMAP.md` T-07, T-18).
# Requires root privileges (`sudo`) and `iproute2`. Not part of `cargo test`.
#
# The server has an ML-KEM key. The first client is post-quantum (handshake
# v0.2, `SPEC.md` §4.7); after it, a classic client without ML-KEM keys
# (v0.1) connects to the same server. Last, the classic client comes back as
# a full tunnel (`0.0.0.0/0`, and `::/0` with an IPv6 ping inside the tunnel
# if the kernel has IPv6). With IPv6 the classic client also reaches the
# server over IPv6 outside the tunnel: the server socket is dual-stack
# (`ROADMAP.md` T-23.8). The full tunnel also survives a move of the client
# to another network.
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
CLI3_PID=""
CLI4_PID=""
SLEEP_PID=""

cleanup() {
    set +e
    local pid
    for pid in "$SLEEP_PID" "$CLI4_PID" "$CLI3_PID" "$CLI2_PID" "$CLI_PID" "$SRV_PID"; do
        if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null; fi
    done
    wait 2>/dev/null || true
    rm -f /run/alpha-alpha-c3.pid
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

# IPv6 on the link and default routes of both families in the client, as on
# a dual-stack host: a full tunnel needs a default gateway per family for the
# route to the server that bypasses the tunnel. Kernels without IPv6 skip the
# IPv6 part of the test.
ip -n "$NS_CLI" route add default via 198.51.100.1
HAVE_IPV6=0
SRV_TUN_ADDRS='"10.77.0.1/24"'
CLI2_ALLOWED='"10.77.0.3/32"'
CLI3_ADDRS='"10.77.0.3/32"'
CLI3_ALLOWED='"0.0.0.0/0"'
if [[ -d /proc/sys/net/ipv6 ]]; then
    HAVE_IPV6=1
    SRV_TUN_ADDRS='"10.77.0.1/24", "fd77::1/64"'
    CLI2_ALLOWED='"10.77.0.3/32", "fd77::3/128"'
    CLI3_ADDRS='"10.77.0.3/32", "fd77::3/128"'
    CLI3_ALLOWED='"0.0.0.0/0", "::/0"'
    ip -n "$NS_SRV" addr add 2001:db8:77::1/64 dev veth-srv nodad
    ip -n "$NS_CLI" addr add 2001:db8:77::2/64 dev veth-cli nodad
    ip -n "$NS_CLI" -6 route add default via 2001:db8:77::1
else
    echo "note: no IPv6 in this kernel, the IPv6 full-tunnel part is skipped"
fi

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
address = [$SRV_TUN_ADDRS]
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
allowed_ips = [$CLI2_ALLOWED]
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

# The classic client again, as a full tunnel.
cat > "$WORKDIR/cli3.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli2.key"
address = [$CLI3_ADDRS]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$SRV_PUB"
allowed_ips = [$CLI3_ALLOWED]
endpoint = "198.51.100.1:51820"
keepalive = 25
EOF
"$ALPHA_BIN" check-config "$WORKDIR/cli3.toml"

# A peer ML-KEM key without an own one is a config error (SPEC.md §4.7.4).
grep -v '^pq_private_key_file' "$WORKDIR/cli.toml" > "$WORKDIR/cli-bad.toml"
if "$ALPHA_BIN" check-config "$WORKDIR/cli-bad.toml" 2>/dev/null; then
    echo "error: check-config accepted pq_public_key without pq_private_key_file" >&2
    exit 1
fi

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-s &
SRV_PID=$!
sleep 0.5

# A second server on the same listen_port must fail instead of joining the
# SO_REUSEPORT group of the first one and taking some of its clients.
echo "Checking that a second server on the same port is refused..."
if timeout 5 ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-s2 \
    2>"$WORKDIR/srv2.err"; then
    echo "error: a second server started on the same listen_port" >&2
    exit 1
fi
if ! grep -q 'Address already in use' "$WORKDIR/srv2.err"; then
    echo "error: a second server on the same listen_port did not fail to bind:" >&2
    cat "$WORKDIR/srv2.err" >&2
    exit 1
fi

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
# Exactly 1400 bytes of UDP payload. Both families must leave 1370
# bytes for the inner packet when the client omits its MTU.
ip -n "$NS_CLI" link set veth-cli mtu 1428
ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli2.toml" --interface alpha-c2 &
CLI2_PID=$!
sleep 1.0

ip -n "$NS_CLI" -o link show dev alpha-c2 | grep -q ' mtu 1370 '
echo "Running ping through the classic tunnel (handshake v0.1)..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1

# The same client over IPv6 outside the tunnel: the server listens on one
# dual-stack socket, so IPv4 and IPv6 clients reach the same port.
if [[ "$HAVE_IPV6" -eq 1 ]]; then
    kill -TERM "$CLI2_PID"
    wait "$CLI2_PID" 2>/dev/null || true
    CLI2_PID=""
    sed 's/^endpoint = .*/endpoint = "[2001:db8:77::1]:51820"/' "$WORKDIR/cli2.toml" \
        > "$WORKDIR/cli4.toml"
    "$ALPHA_BIN" check-config "$WORKDIR/cli4.toml"
    ip -n "$NS_CLI" link set veth-cli mtu 1448
    ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli4.toml" --interface alpha-c4 &
    CLI4_PID=$!
    sleep 1.0
    ip -n "$NS_CLI" -o link show dev alpha-c4 | grep -q ' mtu 1370 '
    echo "Running ping through a tunnel to the server's IPv6 address..."
    ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1
    kill -TERM "$CLI4_PID"
    wait "$CLI4_PID" 2>/dev/null || true
    CLI4_PID=""
fi

# Full tunnel: `alpha up` installs the `/1` halves into the tunnel for each
# family (`ip -6 route add ::/1 ...` for IPv6) and the route to the server
# that bypasses the tunnel.
if [[ -n "$CLI2_PID" ]]; then
    kill -TERM "$CLI2_PID"
    wait "$CLI2_PID" 2>/dev/null || true
    CLI2_PID=""
fi

ip -n "$NS_CLI" link set veth-cli mtu 1500

# A PID file left by a killed `alpha up` names a process that is not alpha
# (here `sleep`): `alpha down` must not signal it, and `alpha up` takes the
# file over.
sleep 300 &
SLEEP_PID=$!
echo "$SLEEP_PID" > /run/alpha-alpha-c3.pid
echo "Checking that alpha down leaves a stale PID alone..."
if "$ALPHA_BIN" down --interface alpha-c3 2>/dev/null; then
    echo "error: alpha down accepted a PID file that no alpha up holds" >&2
    exit 1
fi
if ! kill -0 "$SLEEP_PID" 2>/dev/null; then
    echo "error: alpha down signalled the process from a stale PID file" >&2
    exit 1
fi

ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli3.toml" --interface alpha-c3 &
CLI3_PID=$!
sleep 1.0

echo "Checking the full-tunnel routes..."
ip -n "$NS_CLI" -4 route show 0.0.0.0/1 | grep -q 'dev alpha-c3'
ip -n "$NS_CLI" -4 route show 128.0.0.0/1 | grep -q 'dev alpha-c3'
ip -n "$NS_CLI" -4 route show 198.51.100.1/32 | grep -q 'dev veth-cli'
echo "Running ping over IPv4 inside the full tunnel..."
ip netns exec "$NS_CLI" ping -c 5 -W 2 10.77.0.1
if [[ "$HAVE_IPV6" -eq 1 ]]; then
    ip -n "$NS_CLI" -6 route show ::/1 | grep -q 'dev alpha-c3'
    ip -n "$NS_CLI" -6 route show 8000::/1 | grep -q 'dev alpha-c3'
    echo "Running ping over IPv6 inside the full tunnel..."
    ip netns exec "$NS_CLI" ping -6 -c 5 -W 2 fd77::1
fi

# Another network under the running tunnel (`ROADMAP.md` T-24.4), as in
# service-test.sh.
echo "Moving the full tunnel to another network..."
ip -n "$NS_SRV" addr add 192.0.2.1/24 dev veth-srv noprefixroute
ip -n "$NS_SRV" route add 192.0.2.0/24 dev veth-srv src 198.51.100.1
ip -n "$NS_CLI" link set veth-cli down
ip -n "$NS_CLI" -4 addr flush dev veth-cli
sleep 2
ip -n "$NS_CLI" addr add 192.0.2.2/24 dev veth-cli
ip -n "$NS_CLI" link set veth-cli up
ip -n "$NS_CLI" route add default via 192.0.2.1
moved_at=$SECONDS
until ip netns exec "$NS_CLI" ping -c 1 -W 1 10.77.0.1 >/dev/null; do
    if ((SECONDS - moved_at > 10)); then
        echo "error: no traffic 10 s after the network change" >&2
        ip -n "$NS_CLI" route show >&2
        exit 1
    fi
done
echo "traffic is back $((SECONDS - moved_at)) s after the network change"

# `alpha down` stops the tunnel, which removes the route to the server
# outside the tunnel and its PID file again.
echo "Stopping the full tunnel with alpha down..."
"$ALPHA_BIN" down --interface alpha-c3
wait "$CLI3_PID" 2>/dev/null || true
CLI3_PID=""
if [[ -e /run/alpha-alpha-c3.pid ]]; then
    echo "error: the PID file stayed after alpha down" >&2
    exit 1
fi
if ! kill -0 "$SLEEP_PID" 2>/dev/null; then
    echo "error: the process from the stale PID file is gone" >&2
    exit 1
fi
if ip -n "$NS_CLI" -4 route show 198.51.100.1/32 | grep -q .; then
    echo "error: the route to the server stayed after alpha stopped" >&2
    exit 1
fi

echo "netns-test.sh OK"
