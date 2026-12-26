#!/usr/bin/env bash
# Linux TUN integration test for independent HTTP/2 connections (SPEC.md §12).
# Run as root. No external addresses, host routes or persistent files.
# ALPHA_BIN=... bash scripts/channels-test.sh [standard|balanced|performance|adaptive]
# Optional iperf3 in both directions: BENCH_SECS=5 STREAMS=4 DELAY_MS=10
set -euo pipefail
umask 077

# Every mode runs as PID 1 in fresh PID, network and private mount namespaces.
# Exiting the namespace also stops its children, including on timeout.
test_mode() {
    set -euo pipefail
    local bin=$1 mode=$2 lanes=$3 secs=$4 streams=$5 delay=$6
    local i client server listener direction connected bad
    local server_pub server_pq client_pub client_pq
    local -a common=() profiles=() flags=()
    mount -t tmpfs -o mode=0700,nosuid,nodev,noexec,size=8m tmpfs /run
    cd /run
    ip netns add srv
    ip netns add cli
    ip link add vs netns srv type veth peer name vc netns cli
    ip -n srv -6 addr add 2001:db8:77::1/64 dev vs nodad
    ip -n cli -6 addr add 2001:db8:77::2/64 dev vc nodad
    ip -n srv link set lo up
    ip -n cli link set lo up
    ip -n srv link set vs up
    ip -n cli link set vc up
    # Keep the same RTT from the TCP handshake through both measurements.
    if ((secs && delay)); then
        ip netns exec srv tc qdisc add dev vs root netem delay "${delay}ms"
        ip netns exec cli tc qdisc add dev vc root netem delay "${delay}ms"
    fi

    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj /CN=test-ca -addext 'basicConstraints=critical,CA:TRUE' \
        -keyout ca.key -out ca.pem 2>/dev/null
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj /CN=test-server -keyout tls.key -out tls.csr 2>/dev/null
    echo 'subjectAltName=IP:2001:db8:77::1' > tls.ext
    openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -days 1 -extfile tls.ext -out tls.pem 2>/dev/null

    # One server identity, a distinct client identity and PSK per connection.
    "$bin" genkey -o server.key
    "$bin" genpqkey -o server.pq
    server_pub=$("$bin" pubkey < server.key)
    server_pq=$("$bin" pqpubkey < server.pq)
    cat > server.toml <<EOF
[interface]
private_key_file = "/run/server.key"
pq_private_key_file = "/run/server.pq"
listen_port = 51820
address = ["fd77::1/64"]
mtu = 1380
[https]
listen = "[2001:db8:77::1]:8443"
cert_file = "/run/tls.pem"
key_file = "/run/tls.key"
http2 = true
EOF
    for ((i = 1; i <= lanes; i++)); do
        "$bin" genkey -o "c$i.key"
        "$bin" genpqkey -o "c$i.pq"
        "$bin" genpsk -o "c$i.psk"
        client_pub=$("$bin" pubkey < "c$i.key")
        client_pq=$("$bin" pqpubkey < "c$i.pq")
        cat >> server.toml <<EOF
[[peer]]
public_key = "$client_pub"
pq_public_key = "$client_pq"
psk_file = "/run/c$i.psk"
allowed_ips = ["fd77::2/128"]
EOF
        cat > "c$i.toml" <<EOF
[interface]
private_key_file = "/run/c$i.key"
pq_private_key_file = "/run/c$i.pq"
address = ["fd77::2/128"]
mtu = 1380
[[peer]]
public_key = "$server_pub"
pq_public_key = "$server_pq"
psk_file = "/run/c$i.psk"
allowed_ips = ["fd77::1/128"]
keepalive = 25
transport = "https"
https_framing = "h2"
https_endpoint = "[2001:db8:77::1]:8443"
https_ca_file = "/run/ca.pem"
EOF
        if ((i > 1)); then profiles+=(--channel "c$i.toml"); fi
    done
    if ((lanes > 1)); then common=(--channels "$mode"); fi
    "$bin" check-config server.toml "${common[@]}"
    "$bin" check-config c1.toml "${common[@]}" "${profiles[@]}"
    if [[ $mode == balanced ]]; then
        sed 's/fd77::1\/128/fd77::3\/128/' c2.toml > mismatch.toml
        for bad in c1.toml mismatch.toml; do
            local status=0
            "$bin" check-config c1.toml --channels balanced --channel "$bad" 2>/dev/null || status=$?
            if ((status != 1)); then
                echo "expected rejection of extra profile $bad, got $status" >&2
                exit 1
            fi
        done
    fi

    ip netns exec srv "$bin" up server.toml -i pa-s "${common[@]}" &
    server=$!
    wait_listen 8443 "$server"
    ip netns exec cli "$bin" up c1.toml -i pa-c "${common[@]}" "${profiles[@]}" &
    client=$!
    for ((i = 0; i < 100; i++)); do
        kill -0 "$client" "$server"
        connected=$(ip netns exec cli ss -H6nt state established 'dport = :8443' | wc -l)
        if ((connected == lanes)) &&
            ip netns exec cli ping -6 -n -q -I pa-c -W 1 -c 1 fd77::1 &>/dev/null; then
            break
        fi
        sleep 0.05
    done
    if ((i == 100)); then echo "$mode: tunnel not ready" >&2; exit 1; fi
    # Fail the benchmark if the tunnel came up before the emulated link was active.
    if ((secs && delay)); then
        local ns dev
        for ns in srv cli; do
            if [[ $ns == srv ]]; then dev=vs; else dev=vc; fi
            if ! ip netns exec "$ns" env LC_ALL=C tc -s qdisc show dev "$dev" |
                awk '$1 == "qdisc" { netem = ($2 == "netem") }
                     netem && $1 == "Sent" && $4 > 0 { used = 1 }
                     END { exit !used }'; then
                echo "$mode: no traffic through netem on $dev during setup" >&2
                exit 1
            fi
        done
    fi
    verify_streams 1 1
    verify_streams 24 "$lanes"

    if ((secs)); then
        for direction in up down; do
            if [[ $direction == down ]]; then flags=(-R); fi
            echo "$mode $direction: $streams streams, ${secs}s, ${delay}ms each way"
            ip netns exec srv iperf3 -6 -s -1 -B fd77::1 >/dev/null &
            listener=$!
            wait_listen 5201 "$listener"
            # CPU covers the whole iperf3 call including warm-up. VmHWM spans the process lifetime.
            python3 -I - "$client" "$server" "$mode" "$direction" \
                ip netns exec cli iperf3 -6 -c fd77::1 -B fd77::2 -P "$streams" \
                -t "$secs" -O 1 "${flags[@]}" <<'PY'
import os
import subprocess
import sys
import time
from pathlib import Path


def ticks(proc):
    # Skip pid and (comm), which can contain spaces or parentheses.
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return fields[19], int(fields[11]) + int(fields[12])  # starttime, utime + stime


client, server, mode, direction, *command = sys.argv[1:]
procs = {"client": Path("/proc") / client, "server": Path("/proc") / server}
hz = os.sysconf("SC_CLK_TCK")
before = {role: ticks(proc) for role, proc in procs.items()}
start = time.monotonic()
if rc := subprocess.call(command):
    sys.exit(rc)
elapsed = time.monotonic() - start
for role, proc in procs.items():
    born, total = ticks(proc)
    previous, base = before[role]
    if previous != born or total < base:
        sys.exit(f"invalid {role} CPU counters")
    cpu = 100 * (total - base) / hz / elapsed
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    rss = int(status["VmRSS"].split()[0])
    peak = int(status["VmHWM"].split()[0])
    print(
        f"  {mode} {direction} {role} wall_s={elapsed:.3f} "
        f"cpu_pct={cpu:.2f} rss_kib={rss} vmhwm_kib={peak}"
    )
PY
            wait "$listener"
        done
    fi
    kill -TERM "$client" "$server"
    wait "$client"
    wait "$server"
}

wait_listen() {
    local i listeners
    for ((i = 0; i < 100; i++)); do
        kill -0 "$2"
        listeners=$(ip netns exec srv ss -H6ntl "sport = :$1")
        if [[ -n $listeners ]]; then return; fi
        sleep 0.05
    done
    echo "listener on port $1 not ready" >&2
    exit 1
}

snapshot() {
    # Key by direction and client address:port. Count only bytes received by
    # the opposite kernel. A new connection invalidates the comparison.
    local ns filter
    for ns in srv cli; do
        if [[ $ns == srv ]]; then filter=sport; else filter=dport; fi
        ip netns exec "$ns" ss -H6tniO state established "$filter = :8443" |
            awk -v ns="$ns" -v expected="$lanes" '
                {
                    fields = 0
                    for (i = 5; i <= NF; i++) if ($i ~ /^bytes_received:/) {
                        fields++
                        bytes = $i
                        sub(/^bytes_received:/, "", bytes)
                    }
                    if (fields != 1 || bytes !~ /^[0-9]+$/) invalid = 1
                    else print ns, (ns == "srv" ? $4 : $3), bytes
                }
                END {
                    if (NR != expected) {
                        printf "%s: expected %d established TCP sockets, found %d\n", ns, expected, NR > "/dev/stderr"
                        exit 1
                    }
                    if (invalid) {
                        print ns ": expected one numeric bytes_received per socket, check ss and tcp_diag" > "/dev/stderr"
                        exit 1
                    }
                }' || return 1
    done
}

verify_streams() {
    local count=$1 active=$2 listener
    snapshot > before
    ip netns exec srv python3 -I - "$count" <<'PY' &
import socket
import sys

with socket.socket(socket.AF_INET6) as server:
    server.settimeout(10)
    server.bind(("fd77::1", 5050))
    server.listen(64)
    for _ in range(int(sys.argv[1])):
        with server.accept()[0] as conn:
            conn.settimeout(10)
            while data := conn.recv(65536):
                conn.sendall(data)
PY
    listener=$!
    wait_listen 5050 "$listener"
    ip netns exec cli python3 -I - "$count" <<'PY'
import os
import socket
import sys

streams = []
for _ in range(int(sys.argv[1])):
    conn = socket.create_connection(
        ("fd77::1", 5050), timeout=10, source_address=("fd77::2", 0)
    )
    streams.append((conn, os.urandom(65536)))
for conn, data in streams:
    conn.sendall(data)
    conn.shutdown(socket.SHUT_WR)
for conn, data in streams:
    with conn, conn.makefile("rb") as reply:
        if reply.read(len(data) + 1) != data:
            sys.exit("tunnel echo mismatch")
PY
    wait "$listener"
    snapshot > after
    # A single 64 KiB echo must not be striped. Many distinct TCP flows
    # must use every lane in both directions, beyond handshake traffic.
    awk -v count="$count" -v lanes="$lanes" -v expected="$active" '
        FILENAME == "before" { base[$1,$2] = $3; next }
        {
            if (!(($1,$2) in base) || $3 < base[$1,$2]) exit 1
            delta = $3 - base[$1,$2]
            if (delta >= 65536) used[$1]++
            else if (expected == 1 && delta > 8192) exit 1
            delete base[$1,$2]
            total[$1]++
        }
        END {
            printf "  TCP flows %d, active channels up %d, down %d (expected %d)\n", count, used["srv"], used["cli"], expected
            if (length(base) || total["srv"] != lanes || total["cli"] != lanes ||
                used["srv"] != expected || used["cli"] != expected) exit 1
        }' before after
}

bin=$(realpath -e "${ALPHA_BIN:-./target/debug/alpha}")
secs=${BENCH_SECS:-0}
streams=${STREAMS:-4}
delay=${DELAY_MS:-0}
if [[ $EUID != 0 || ! -x $bin || ! -c /dev/net/tun ]]; then
    echo 'requires root, executable ALPHA_BIN and TUN on Linux' >&2
    exit 1
fi
if ! [[ $secs =~ ^([0-9]|[1-5][0-9]|60)$ && $streams =~ ^([1-9]|1[0-6])$ &&
        $delay =~ ^([0-9]|[1-9][0-9]|100)$ ]]; then
    echo 'expected BENCH_SECS=0..60, STREAMS=1..16, DELAY_MS=0..100' >&2
    exit 1
fi
deps=(ip ss ping openssl python3 unshare mount timeout awk sed)
if ((secs)); then deps+=(iperf3 tc); fi
for tool in "${deps[@]}"; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done
if (($# == 0)); then set -- standard balanced performance adaptive; fi
export RUST_LOG=${RUST_LOG:-warn}
export -f test_mode wait_listen snapshot verify_streams
for mode in "$@"; do
    case "$mode" in
        standard) lanes=1 ;;
        balanced) lanes=2 ;;
        performance|adaptive) lanes=4 ;;
        *) echo "unknown mode: $mode" >&2; exit 1 ;;
    esac
    echo "Testing $mode with $lanes TCP/IPv6 channels"
    timeout -k 3 "$((45 + 2 * secs))" unshare --net --mount --pid --fork \
        --mount-proc --propagation private --kill-child bash -c 'test_mode "$@"' \
        -- "$bin" "$mode" "$lanes" "$secs" "$streams" "$delay"
    echo "$mode OK"
done
