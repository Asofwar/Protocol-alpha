#!/usr/bin/env bash
# Paired throughput and CPU cost of Alpha, wireguard-go and amneziawg-go in
# network namespaces (`ROADMAP.md` T-14.5, method in `docs/benchmarks.md`).
#
# Each round runs every build in turn on the same veth pairs, so slow drifts
# of a shared machine hit all builds alike. Besides throughput it reports
# the tunnel processes' CPU seconds and context switches per gigabyte
# moved, which depend much less on the machine's noise.
#
# Requires root, iproute2, iperf3, python3; for `wg`, wireguard-tools and a
# wireguard-go binary. For `awg`, amneziawg-tools and amneziawg-go.
# For Alpha over TCP, openssl and ss. For DELAY_MS, tc and netem.
#
# Usage: sudo [ROUNDS=3] [SECS=8] [CLIENTS=1] [PIN=1] [VERIFY_MB=100] \
#            [THREADS=1] [IPERF_ARGS="-P 4"] [WG_GO_BIN=wireguard-go] \
#            scripts/bench-pair.sh LABEL=BIN[,CLIENT_BIN] [...] [wg] [awg]
#
#   AWG_BIN      amneziawg-tools executable (default awg)
#   AWG_GO_BIN   AmneziaWG userspace executable (default amneziawg-go)
#   BIN          the `alpha` binary of a build; with CLIENT_BIN the clients
#                run that instead (same `up <config> --interface <name>`
#                arguments), e.g. `examples/portable_loop` for the loop of
#                the Windows, macOS and Android clients (T-14.7)
#   CLIENTS=K    K clients, each in its own namespace with its own veth to
#                the server, run iperf3 at the same time (a server with
#                many clients, T-14.6); the result is their sum
#   PIN=1        server on CPUs 2,3, clients on CPUs 0,1 (two 2-core hosts)
#   VERIFY_MB=N  first send N MiB of random bytes through each implementation
#                in both directions (first client) and compare SHA-256
#                (iperf3 does not check payload)
#   THREADS=1    per-thread share of run time and run-queue wait
#   ALPHA_TRANSPORT=tcp  Alpha over TLS and HTTP/2, no UDP fallback
#                 (default udp; wg/awg always use UDP)
#   UNDERLAY=6  IPv6 between peers, still IPv4 for the inner TCP stream
#   DELAY_MS=N  add N milliseconds of one-way delay at each end with netem
#   TCP_MAX_MIB  maximum TCP receive/send buffers in each test namespace
#                (0 leaves both unchanged; otherwise 8..128 MiB)
#   ROTATE=1    shift the first build by one each round (default 0)
#   RTT=1       measure idle and loaded RTT with ping on the first client
#   RTT=mono    use Python monotonic time and a Linux ICMP datagram socket
#   IPERF_ARGS   extra iperf3 client flags, e.g. "-P 4", "-R" (server to
#                clients) or "-C cubic"
set -euo pipefail
umask 077

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi
if [[ $# -eq 0 ]]; then
    # The comment block at the top of this file.
    awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0" >&2
    exit 1
fi

ROUNDS="${ROUNDS:-3}"
SECS="${SECS:-8}"
CLIENTS="${CLIENTS:-1}"
VERIFY_MB="${VERIFY_MB:-0}"
WG_GO_BIN="${WG_GO_BIN:-wireguard-go}"
AWG_BIN="${AWG_BIN:-awg}"
AWG_GO_BIN="${AWG_GO_BIN:-amneziawg-go}"
TCP_MAX_MIB="${TCP_MAX_MIB-0}"
ROTATE="${ROTATE-0}"
if ! [[ $TCP_MAX_MIB =~ ^(0|[1-9][0-9]{0,2})$ && $ROTATE =~ ^[01]$ ]] ||
    ((TCP_MAX_MIB != 0 && (TCP_MAX_MIB < 8 || TCP_MAX_MIB > 128))); then
    echo "error: TCP_MAX_MIB must be 0 or 8..128, ROTATE 0 or 1" >&2
    exit 1
fi
ALPHA_TRANSPORT="${ALPHA_TRANSPORT:-udp}"
RTT="${RTT:-0}"
if ! [[ $ALPHA_TRANSPORT =~ ^(udp|tcp)$ && $RTT =~ ^(0|1|mono)$ && $VERIFY_MB =~ ^(0|[1-9][0-9]{0,4})$ ]]; then
    echo 'error: ALPHA_TRANSPORT must be udp or tcp, RTT 0, 1 or mono, VERIFY_MB 0..99999' >&2
    exit 1
fi
if [[ $ALPHA_TRANSPORT == tcp ]]; then
    for bin in openssl ss; do
        command -v "$bin" >/dev/null || { echo "error: $bin not found" >&2; exit 1; }
    done
fi
UNDERLAY="${UNDERLAY:-4}"
DELAY_MS="${DELAY_MS:-0}"
if ! [[ $UNDERLAY =~ ^[46]$ && $DELAY_MS =~ ^(0|[1-9][0-9]{0,2})$ &&
        $SECS =~ ^[1-9][0-9]{0,3}$ && $ROUNDS =~ ^[1-9][0-9]{0,2}$ ]]; then
    echo "error: UNDERLAY must be 4 or 6, DELAY_MS 0..999, SECS 1..9999, ROUNDS 1..999" >&2
    exit 1
fi
if ((DELAY_MS)); then command -v tc >/dev/null || { echo 'error: tc not found' >&2; exit 1; }; fi
MTU=1380
NS_SRV="pair-srv"
SRV_IP="10.77.0.1"
WG_SRV_IP="10.78.0.1"
TS_SRV=()
TS_CLI=()
if [[ -n "${PIN:-}" ]]; then
    TS_SRV=(taskset -c '2,3')
    TS_CLI=(taskset -c '0,1')
fi
if ! [[ "$CLIENTS" =~ ^[1-9][0-9]?$ ]]; then
    echo "error: CLIENTS must be 1..99" >&2
    exit 1
fi

for bin in iperf3 ip python3; do
    command -v "$bin" >/dev/null 2>&1 || { echo "error: $bin not found" >&2; exit 1; }
done
LABELS=()
BINS=()
CLIENT_BINS=()
for spec in "$@"; do
    if [[ "$spec" == wg || "$spec" == awg ]]; then
        tools=(wg "$WG_GO_BIN")
        if [[ $spec == awg ]]; then tools=("$AWG_BIN" "$AWG_GO_BIN"); fi
        for bin in "${tools[@]}"; do
            command -v "$bin" >/dev/null 2>&1 || { echo "error: $bin not found" >&2; exit 1; }
        done
        LABELS+=("$spec-go")
        BINS+=("")
        CLIENT_BINS+=("")
        continue
    fi
    [[ "$spec" == *=* ]] || { echo "error: expected LABEL=BIN, wg or awg, got $spec" >&2; exit 1; }
    bins="${spec#*=}"
    server_bin="${bins%%,*}"
    client_bin="${bins#*,}"
    for bin in "$server_bin" "$client_bin"; do
        [[ -x "$bin" ]] || { echo "error: $bin is not executable" >&2; exit 1; }
    done
    LABELS+=("${spec%%=*}")
    BINS+=("$server_bin")
    CLIENT_BINS+=("$client_bin")
done

# Client i: namespace pair-c<i>, underlay per veth pair, tunnel
# address 10.77.<i>.2 (Alpha) and 10.78.<i>.2 (wireguard-go).
cli_ns() { echo "pair-c$1"; }
cli_underlay() {
    if [[ $UNDERLAY == 6 ]]; then echo "2001:db8:$1::"; else echo "198.51.$((100 + $1))."; fi
}
server_address() {
    local host
    host="$(cli_underlay "$1")1"
    if [[ $UNDERLAY == 6 ]]; then echo "[$host]"; else echo "$host"; fi
}

WORKDIR="$(mktemp -d /tmp/alpha-pair-XXXXXX)"
CREATED_NS=()
TUNNEL_PIDS=()
TUNNEL_ROLES=()

stop_tunnel() {
    local pid
    for pid in "${TUNNEL_PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
    for pid in "${TUNNEL_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
    TUNNEL_PIDS=()
    TUNNEL_ROLES=()
}

cleanup() {
    set +e
    stop_tunnel
    local ns
    for ns in "${CREATED_NS[@]}"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
    done
    sleep 0.3
    for ns in "${CREATED_NS[@]}"; do ip netns del "$ns" 2>/dev/null; done
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# Only touch TCP settings after creating and entering a fresh namespace.
# Linux uses these same controls for IPv4 and IPv6 TCP sockets.
create_ns() {
    ip netns add "$1" || return 1
    CREATED_NS+=("$1")
    ip netns exec "$1" python3 -I - "$1" "$TCP_MAX_MIB" "$$" <<'PY' || return 1
from pathlib import Path
import sys

ns, mib, parent = sys.argv[1:]
if Path("/proc/self/ns/net").samefile(f"/proc/{parent}/ns/net"):
    sys.exit(f"error: failed to enter {ns}")
limit = int(mib) << 20
limits = []
for name in ("tcp_rmem", "tcp_wmem"):
    path = Path("/proc/sys/net/ipv4") / name
    low, default, high = map(int, path.read_text().split())
    if limit:
        if limit < max(low, default):
            sys.exit(f"error: TCP_MAX_MIB too small for {ns} {name}")
        path.write_text(f"{low} {default} {limit}\n")
        actual = list(map(int, path.read_text().split()))
        if actual != [low, default, limit]:
            sys.exit(f"error: unexpected {ns} {name} values: {actual}")
        high = actual[2]
    limits.append(f"{name}={high}")
print(f"{ns} TCP maxima (bytes):", *limits)
PY
    ip -n "$1" link set lo up
}

create_ns "$NS_SRV"
for i in $(seq 1 "$CLIENTS"); do
    ns="$(cli_ns "$i")"
    net="$(cli_underlay "$i")"
    create_ns "$ns"
    ip link add "veth-ps$i" type veth peer name "veth-pc$i"
    ip link set "veth-ps$i" netns "$NS_SRV"
    ip link set "veth-pc$i" netns "$ns"
    if [[ $UNDERLAY == 6 ]]; then
        ip -n "$NS_SRV" -6 addr add "${net}1/64" dev "veth-ps$i" nodad
        ip -n "$ns" -6 addr add "${net}2/64" dev "veth-pc$i" nodad
    else
        ip -n "$NS_SRV" addr add "${net}1/24" dev "veth-ps$i"
        ip -n "$ns" addr add "${net}2/24" dev "veth-pc$i"
    fi
    ip -n "$NS_SRV" link set "veth-ps$i" up
    ip -n "$ns" link set "veth-pc$i" up
    if ((DELAY_MS)); then
        ip netns exec "$NS_SRV" tc qdisc add dev "veth-ps$i" root netem delay "${DELAY_MS}ms"
        ip netns exec "$ns" tc qdisc add dev "veth-pc$i" root netem delay "${DELAY_MS}ms"
    fi
    # One iperf3 server per client: a server runs one test at a time.
    ip netns exec "$NS_SRV" "${TS_SRV[@]}" iperf3 -s -D -p $((5200 + i)) >/dev/null 2>&1
done

# A private CA and one short-lived certificate cover all the test server's
# veth addresses. Only the Alpha clients in this run trust the CA.
append_https() {
    local i sans="" listen=0.0.0.0
    if [[ $UNDERLAY == 6 ]]; then listen="[::]"; fi
    for i in $(seq 1 "$CLIENTS"); do
        sans+="${sans:+,}IP:$(cli_underlay "$i")1"
    done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 1 -subj "/CN=Alpha bench CA" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign" -keyout "$WORKDIR/ca.key" -out "$WORKDIR/ca.pem"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -subj "/CN=Alpha bench" -keyout "$WORKDIR/link.key" -out "$WORKDIR/link.csr"
    cat >"$WORKDIR/link.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$sans
EOF
    openssl x509 -req -in "$WORKDIR/link.csr" -CA "$WORKDIR/ca.pem" -CAkey "$WORKDIR/ca.key" \
        -CAcreateserial -days 1 -extfile "$WORKDIR/link.ext" -out "$WORKDIR/link.pem"
    cat >>"$WORKDIR/srv.toml" <<EOF

[https]
listen = "$listen:51820"
cert_file = "$WORKDIR/link.pem"
key_file = "$WORKDIR/link.key"
EOF
}

# Keys and configs for the Alpha builds (generated here, removed on exit).
first_alpha=""
for bin in "${BINS[@]}"; do
    if [[ -n "$bin" ]]; then
        first_alpha="$bin"
        break
    fi
done
if [[ -n "$first_alpha" ]]; then
    "$first_alpha" genkey --output "$WORKDIR/srv.key"
    SRV_PUB="$("$first_alpha" pubkey < "$WORKDIR/srv.key")"
    cat > "$WORKDIR/srv.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/srv.key"
listen_port = 51820
address = ["$SRV_IP/16"]
mtu = $MTU
EOF
    if [[ $ALPHA_TRANSPORT == tcp ]]; then append_https; fi
    for i in $(seq 1 "$CLIENTS"); do
        "$first_alpha" genkey --output "$WORKDIR/cli$i.key"
        cat >> "$WORKDIR/srv.toml" <<EOF

[[peer]]
public_key = "$("$first_alpha" pubkey < "$WORKDIR/cli$i.key")"
allowed_ips = ["10.77.$i.2/32"]
EOF
        cat > "$WORKDIR/cli$i.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli$i.key"
address = ["10.77.$i.2/32"]
mtu = $MTU

[[peer]]
public_key = "$SRV_PUB"
allowed_ips = ["$SRV_IP/32"]
EOF
        if [[ $ALPHA_TRANSPORT == tcp ]]; then
            cat >>"$WORKDIR/cli$i.toml" <<EOF
transport = "https"
https_endpoint = "$(server_address "$i"):51820"
https_ca_file = "$WORKDIR/ca.pem"
https_framing = "h2"
EOF
        else
            echo "endpoint = \"$(server_address "$i"):51820\"" >>"$WORKDIR/cli$i.toml"
        fi
    done
fi

# start_alpha <bin> <client bin>: server and clients up, every tunnel
# answering.
start_alpha() {
    local i
    ip netns exec "$NS_SRV" "${TS_SRV[@]}" "$1" up "$WORKDIR/srv.toml" \
        --interface alpha-ps >/dev/null 2>&1 &
    TUNNEL_PIDS+=($!)
    TUNNEL_ROLES+=(srv)
    sleep 0.4
    for i in $(seq 1 "$CLIENTS"); do
        # The PID file is per interface name, so every client needs its own.
        ip netns exec "$(cli_ns "$i")" "${TS_CLI[@]}" "$2" up "$WORKDIR/cli$i.toml" \
            --interface "alpha-pc$i" >/dev/null 2>&1 &
        TUNNEL_PIDS+=($!)
        TUNNEL_ROLES+=("cli$i")
    done
    sleep 0.8
    for i in $(seq 1 "$CLIENTS"); do
        ip netns exec "$(cli_ns "$i")" ping -c 2 -W 2 "$SRV_IP" >/dev/null
        if [[ $ALPHA_TRANSPORT == tcp ]]; then
            if ! ip netns exec "$(cli_ns "$i")" ss -Hnt state established 'dport = :51820' | grep . >/dev/null; then
                echo "error: client $i has no established TCP link to the Alpha server" >&2
                exit 1
            fi
        fi
    done
}

# start_wg <label>: identical topology and new keys for each userspace daemon.
start_wg() {
    local i ns peers=() opts=() tool=wg daemon="$WG_GO_BIN" dev=wg
    if [[ $1 == awg-go ]]; then
        tool="$AWG_BIN"
        daemon="$AWG_GO_BIN"
        dev=awg
        # Fixed padding and packet counts make each AWG run comparable.
        opts=(jc 4 jmin 40 jmax 80 s1 24 s2 32 s3 16 s4 16)
    fi
    "$tool" genkey > "$WORKDIR/wg-srv.key"
    ip netns exec "$NS_SRV" "${TS_SRV[@]}" env WG_PROCESS_FOREGROUND=1 \
        "$daemon" "$dev-ps" >/dev/null 2>&1 &
    TUNNEL_PIDS+=($!)
    TUNNEL_ROLES+=(srv)
    for i in $(seq 1 "$CLIENTS"); do
        "$tool" genkey > "$WORKDIR/wg-cli$i.key"
        ip netns exec "$(cli_ns "$i")" "${TS_CLI[@]}" env WG_PROCESS_FOREGROUND=1 \
            "$daemon" "$dev-pc$i" >/dev/null 2>&1 &
        TUNNEL_PIDS+=($!)
        TUNNEL_ROLES+=("cli$i")
        peers+=(peer "$("$tool" pubkey < "$WORKDIR/wg-cli$i.key")" allowed-ips "10.78.$i.2/32")
    done
    sleep 0.7
    ip netns exec "$NS_SRV" "$tool" set "$dev-ps" listen-port 51821 \
        "${opts[@]}" private-key "$WORKDIR/wg-srv.key" "${peers[@]}"
    ip -n "$NS_SRV" addr add "$WG_SRV_IP/16" dev "$dev-ps"
    ip -n "$NS_SRV" link set "$dev-ps" mtu "$MTU" up
    for i in $(seq 1 "$CLIENTS"); do
        ns="$(cli_ns "$i")"
        ip netns exec "$ns" "$tool" set "$dev-pc$i" "${opts[@]}" private-key "$WORKDIR/wg-cli$i.key" \
            peer "$("$tool" pubkey < "$WORKDIR/wg-srv.key")" allowed-ips "$WG_SRV_IP/32" \
            endpoint "$(server_address "$i"):51821"
        ip -n "$ns" addr add "10.78.$i.2/32" dev "$dev-pc$i"
        ip -n "$ns" link set "$dev-pc$i" mtu "$MTU" up
        ip -n "$ns" route add "$WG_SRV_IP/32" dev "$dev-pc$i"
    done
    for i in $(seq 1 "$CLIENTS"); do
        ip netns exec "$(cli_ns "$i")" ping -c 2 -W 2 "$WG_SRV_IP" >/dev/null
    done
}

# Sum of user+system CPU ticks and of context switches over all threads.
cpu_ticks() {
    local pid total=0 f
    for pid in "$@"; do
        read -r -a f < "/proc/$pid/stat"
        total=$((total + f[13] + f[14]))
    done
    echo "$total"
}
ctx_switches() {
    local pid st k v total=0
    for pid in "$@"; do
        for st in /proc/"$pid"/task/*/status; do
            while read -r k v; do
                case "$k" in
                    voluntary_ctxt_switches: | nonvoluntary_ctxt_switches:) total=$((total + v)) ;;
                esac
            done < "$st"
        done
    done
    echo "$total"
}
# Join by thread ID. A worker can disappear between samples or share its
# name with another worker. Read /proc directly to minimize sampling cost.
thread_stats() {
    local i t name run wait stamp
    for i in "${!TUNNEL_PIDS[@]}"; do
        for t in /proc/"${TUNNEL_PIDS[$i]}"/task/*; do
            read -r name 2>/dev/null <"$t/comm" || continue
            read -r run wait _ 2>/dev/null <"$t/schedstat" || continue
            read -r stamp _ </proc/uptime
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "${t##*/}" "${TUNNEL_ROLES[$i]}" "$name" "$run" "$wait" "$stamp"
        done
    done
}
thread_delta() {
    LC_ALL=C awk -F '\t' '
        NR == FNR {role[$1]=$2; name[$1]=$3; cpu[$1]=$4; queue[$1]=$5; start[$1]=$6; next}
        $1 in start && $2 == role[$1] && $3 == name[$1] && $6 > start[$1] {
            s = $6 - start[$1]
            run = ($4 - cpu[$1]) / 1e7 / s; wait = ($5 - queue[$1]) / 1e7 / s
            if (run >= 100.5 || wait >= 100.5 || run < 0 || wait < 0) {
                printf "    %-5s %-14s inconsistent counters: CPU %.3fs, wait %.3fs in %.3fs; CPU/GB unreliable\n", $2, $3, run*s/100, wait*s/100, s
                next
            }
            if (run > 2 && wait >= 0) printf "    %-5s %-14s run %3.0f%%  run-queue wait %3.0f%%\n", $2, $3, run, wait
        }' "$1" "$2"
}
# Account for setup and TCP drain outside iperf's requested duration.
# Guest time is already counted under user/nice in /proc/stat.
idle_ticks() {
    awk '/^cpu / { printf "%.0f %.0f\n", $5, $2+$3+$4+$5+$6+$7+$8+$9; exit }' /proc/stat
}

# Linux ping sockets use a kernel-assigned echo ID and checksum. No raw
# sockets or wall-clock timestamps. The 56-byte payload matches ping's size.
latency_mono() {
    ip netns exec "$(cli_ns 1)" "${TS_CLI[@]}" python3 -I - "$1" "$2" "$$" <<'PY'
import os, select, socket, struct, sys, time
from pathlib import Path

dst, count, parent = sys.argv[1:]
if (dst not in ("10.77.0.1", "10.78.0.1") or not count.isascii() or
        not count.isdecimal() or len(count) > 5 or not 1 <= int(count) <= 99990):
    sys.exit("error: invalid RTT target or probe count")
count = int(count)
ns = Path("/proc/self/ns/net")
if ns.samefile(f"/proc/{parent}/ns/net") or not ns.samefile("/run/netns/pair-c1"):
    sys.exit("error: RTT probe outside first client namespace")

def ping_socket():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)

try:
    sock = ping_socket()
except PermissionError:
    # A fresh namespace can disable ping sockets even for root. Grant only
    # the current group access, and restore the range before sending.
    groups = Path("/proc/sys/net/ipv4/ping_group_range")
    old = groups.read_text()
    gid = os.getegid()
    groups.write_text(f"{gid} {gid}\n")
    try:
        sock = ping_socket()
    finally:
        groups.write_text(old)
    if groups.read_text() != old:
        sys.exit("error: could not restore ping_group_range")

sock.connect((dst, 0))
sock.setblocking(False)
ident = sock.getsockname()[1]
header = struct.Struct("!BBHHH")
step, timeout = 100_000_000, 3_000_000_000
sent, pending = 0, {}
due = time.monotonic_ns()
while sent < count or pending:
    now = time.monotonic_ns()
    if sent < count and now >= due:
        if now - due >= step:
            sys.exit("error: missed RTT probe interval")
        sent += 1
        seq = sent & 0xffff
        payload = os.urandom(56)  # Also disambiguates sequence wrap.
        request = header.pack(8, 0, 0, ident, seq) + payload
        pending[seq] = time.monotonic_ns(), payload
        if sock.send(request) != len(request):
            sys.exit("error: short ICMP send")
        due += step
        continue

    deadlines = [due] if sent < count else []
    for seq, (start, _) in list(pending.items()):
        if now >= start + timeout:
            del pending[seq]
        else:
            deadlines.append(start + timeout)
    if not deadlines:
        break
    if not select.select([sock], [], [], (min(deadlines) - now) / 1e9)[0]:
        continue
    try:
        reply, source = sock.recvfrom(65)
    except BlockingIOError:
        continue
    received = time.monotonic_ns()
    if len(reply) != 64 or source[0] != dst:
        continue
    kind, code, _, echo_id, seq = header.unpack_from(reply)
    if (kind, code, echo_id) != (0, 0, ident) or seq not in pending:
        continue
    start, payload = pending[seq]
    if reply[8:] != payload or received >= start + timeout:
        continue
    if received < start:
        sys.exit("error: negative monotonic RTT")
    del pending[seq]
    print(f"time={(received - start) / 1e6:.6f} ms")
PY
}

# The first client samples the same inner IP as iperf, once before and
# once during the run. A missing echo counts as loss, never as zero RTT.
latency() {
    local dst=$1 count=$2
    if [[ $RTT == mono ]]; then
        latency_mono "$dst" "$count"
        return
    fi
    local rc=0
    LC_ALL=C ip netns exec "$(cli_ns 1)" "${TS_CLI[@]}" ping -n -i 0.1 -W 3 -c "$count" "$dst" \
        2>"$WORKDIR/ping.err" || rc=$?
    # A clock discontinuity can yield bogus RTTs even on a successful exit.
    if [[ -s "$WORKDIR/ping.err" ]]; then
        cat "$WORKDIR/ping.err" >&2
        return 2
    fi
    ((rc < 2))
}
percentiles() {
    local log=$1 count=$2
    sed -nE 's/.*time[=<]([0-9.]+) ms.*/\1/p' "$log" | LC_ALL=C sort -n |
        LC_ALL=C awk -v count="$count" '{ v[NR]=$1 } END {
            if (!NR) {printf "no replies (0/%d)", count; exit}
            printf "p50 %.3f ms  p95 %.3f ms  replies %d/%d", v[int((NR+1)/2)], v[int((95*NR+99)/100)],NR,count
        }'
}

# measure <round> <label> <server ip>: one iperf3 run per client at the same
# time, one result line for their sum.
measure() {
    local round="$1" label="$2" dst="$3" c0 c1 s0 s1 i0 i1 t0 t1 i ipids=()
    local probe="" count=$((10 * SECS))
    if [[ $RTT != 0 ]]; then
        latency "$dst" 10 >"$WORKDIR/idle"
    fi
    c0="$(cpu_ticks "${TUNNEL_PIDS[@]}")"
    s0="$(ctx_switches "${TUNNEL_PIDS[@]}")"
    read -r i0 t0 < <(idle_ticks)
    if [[ -n "${THREADS:-}" ]]; then thread_stats > "$WORKDIR/sched0"; fi
    if [[ $RTT != 0 ]]; then
        latency "$dst" "$count" >"$WORKDIR/loaded" &
        probe=$!
    fi
    for i in $(seq 1 "$CLIENTS"); do
        # shellcheck disable=SC2086 # IPERF_ARGS is a list of flags
        ip netns exec "$(cli_ns "$i")" "${TS_CLI[@]}" iperf3 -c "$dst" -p $((5200 + i)) \
            -t "$SECS" ${IPERF_ARGS:-} -J > "$WORKDIR/iperf$i.json" &
        ipids+=($!)
    done
    for i in "${ipids[@]}"; do wait "$i"; done
    if [[ -n "${THREADS:-}" ]]; then thread_stats > "$WORKDIR/sched1"; fi
    c1="$(cpu_ticks "${TUNNEL_PIDS[@]}")"
    s1="$(ctx_switches "${TUNNEL_PIDS[@]}")"
    read -r i1 t1 < <(idle_ticks)
    if [[ -n $probe ]]; then
        wait "$probe"
        printf "  %s · idle %s · loaded %s\n" "$label" \
            "$(percentiles "$WORKDIR/idle" 10)" "$(percentiles "$WORKDIR/loaded" "$count")"
    fi
    python3 -I - "$round" "$label" "$WORKDIR" "$CLIENTS" "$((c1 - c0))" "$((s1 - s0))" \
        "$((i1 - i0))" "$(getconf CLK_TCK)" "$((t1 - t0))" <<'PY' | tee -a "$WORKDIR/results"
import json, sys
rnd, label, workdir, clients, ticks, csw, idle, hz, elapsed = sys.argv[1:]
bits = nbytes = retr = 0
for i in range(1, int(clients) + 1):
    end = json.load(open(f"{workdir}/iperf{i}.json"))["end"]
    bits += end["sum_received"]["bits_per_second"]
    nbytes += end["sum_received"]["bytes"]
    retr += end["sum_sent"].get("retransmits", 0)
gb = nbytes / 1e9
cpu = int(ticks) / int(hz)
print(f"r{rnd} {label:<12} {bits / 1e9:6.3f} Gbit/s  "
      f"cpu/GB {cpu / gb:5.2f} s  csw/GB {int(csw) / gb / 1e3:5.0f}k  "
      f"retr {retr}  idle {100 * int(idle) / max(1, int(elapsed)):3.0f}%")
PY
    if [[ -n "${THREADS:-}" ]]; then
        thread_delta "$WORKDIR/sched0" "$WORKDIR/sched1"
    fi
}

# verify <label>: SHA-256 of random bytes sent both ways through the tunnel
# of the first client.
verify() {
    local label="$1" server="$2" want got dir rx_ns tx_ns ip rx stream ready
    head -c "${VERIFY_MB}M" /dev/urandom > "$WORKDIR/data"
    want="$(sha256sum < "$WORKDIR/data" | cut -d' ' -f1)"
    for dir in up down; do
        rx_ns="$NS_SRV"
        tx_ns="$(cli_ns 1)"
        ip="$server"
        if [[ "$dir" == down ]]; then
            rx_ns="$(cli_ns 1)"
            tx_ns="$NS_SRV"
            ip="${server%.*.*}.1.2"
        fi
        # A fresh pipe signals listen() for this direction without using up
        # the receiver's only accept(). EOF also reports a failed startup.
        exec {stream}< <(exec ip netns exec "$rx_ns" python3 -I -c '
import hashlib, socket, sys
s = socket.create_server((sys.argv[1], 5301))
print("ready", flush=True)
c, _ = s.accept()
h = hashlib.sha256()
while b := c.recv(1 << 20):
    h.update(b)
print(h.hexdigest())' "$ip")
        rx=$!
        if ! IFS= read -r -t 10 -u "$stream" ready || [[ $ready != ready ]]; then
            echo "error: $label SHA-256 receiver ($dir) exited or timed out before listening (10 s)" >&2
            kill -KILL "$rx" 2>/dev/null || true
            wait "$rx" 2>/dev/null || true
            exit 1
        fi
        ip netns exec "$tx_ns" python3 -I -c '
import socket, sys
c = socket.create_connection((sys.argv[1], 5301))
with open(sys.argv[2], "rb") as f:
    while b := f.read(1 << 20):
        c.sendall(b)
c.shutdown(socket.SHUT_WR)
c.recv(1)' "$ip" "$WORKDIR/data"
        if ! wait "$rx" || ! IFS= read -r -u "$stream" got; then
            echo "error: $label SHA-256 receiver ($dir) failed during transfer" >&2
            exit 1
        fi
        exec {stream}<&-
        if [[ "$got" != "$want" ]]; then
            echo "error: $label corrupted data ($dir): sha256 $got, want $want" >&2
            exit 1
        fi
    done
    rm -f "$WORKDIR/data"
    echo "$label: ${VERIFY_MB} MiB both ways, SHA-256 matches"
}

start_case() {
    local n="$1"
    if [[ -z ${BINS[$n]} ]]; then
        start_wg "${LABELS[$n]}"
        destination="$WG_SRV_IP"
    else
        start_alpha "${BINS[$n]}" "${CLIENT_BINS[$n]}"
        destination="$SRV_IP"
    fi
}

if [[ "$VERIFY_MB" -gt 0 ]]; then
    for i in "${!LABELS[@]}"; do
        start_case "$i"
        verify "${LABELS[$i]}" "$destination"
        stop_tunnel
    done
fi

for round in $(seq 1 "$ROUNDS"); do
    offset=$((ROTATE * (round - 1)))
    for pos in "${!LABELS[@]}"; do
        i=$(((pos + offset) % ${#LABELS[@]}))
        start_case "$i"
        measure "$round" "${LABELS[$i]}" "$destination"
        stop_tunnel
        sleep 0.3
    done
done

if [[ -n "$first_alpha" ]]; then echo "Alpha transport: $ALPHA_TRANSPORT (wg/awg always UDP)"; fi
echo "IPv$UNDERLAY underlay, ${DELAY_MS} ms added per direction, MTU $MTU, ROTATE=$ROTATE, RTT=$RTT"
echo "summary over $ROUNDS rounds of ${SECS} s, $CLIENTS client(s)${PIN:+, pinned}${IPERF_ARGS:+, iperf3 $IPERF_ARGS}:"
python3 -I - "$WORKDIR/results" <<'PY'
import re, statistics, sys
rows = {}
for line in open(sys.argv[1]):
    m = re.match(r"r\d+ (\S+)\s+([\d.]+) Gbit/s\s+cpu/GB\s+([\d.]+) s\s+csw/GB\s+(\d+)k", line)
    if m:
        rows.setdefault(m[1], []).append(tuple(float(x) for x in m.groups()[1:]))
for label, runs in rows.items():
    g, c, s = zip(*runs)
    print(f"  {label:<12} {min(g):.2f}-{max(g):.2f} Gbit/s  "
          f"cpu/GB median {statistics.median(c):.2f} s  csw/GB median {statistics.median(s):.0f}k")
PY
