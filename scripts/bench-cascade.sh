#!/usr/bin/env bash
# Local two-hop lab over IPv6. See docs/benchmarks.md (T-29.14).
set -euo pipefail
umask 077
SECS=${SECS:-30}
STREAMS=${STREAMS:-4}
export FIRST_HOP=${FIRST_HOP-h2}
if [[ $FIRST_HOP != h2 && $FIRST_HOP != udp ]]; then
    echo "FIRST_HOP must be h2 or udp" >&2
    exit 2
fi
export SECOND_DIALER=${SECOND_DIALER-relay}
if [[ $SECOND_DIALER != relay && $SECOND_DIALER != exit ]]; then
    echo "SECOND_DIALER must be relay or exit" >&2
    exit 2
fi
if [[ -v RELAY_CPU && ! $RELAY_CPU =~ ^(0|[1-9][0-9]{0,5})$ ]]; then
    echo 'RELAY_CPU must be a single CPU number (0..999999)' >&2
    exit 2
fi
pgo=0
relay_path=
if [[ ${1-} == --pgo ]]; then
    shift
    if [[ -t 1 ]]; then echo "Redirect --pgo stdout to a private tar file or pipe" >&2; exit 2; fi
    pgo=1
elif [[ ${1-} == --relay-only && $# == 3 && -n $2 && $2 != -* && -n $3 && $3 != -* ]]; then
    relay_path=$3
    set -- "$2"
fi
if [[ $EUID != 0 || $# != 1 || -z ${1-} || $1 == -* || ! $SECS =~ ^[1-9][0-9]{0,2}$ || ! $STREAMS =~ ^[1-8]$ ]] ||
    (( SECS < 2 || SECS > 180 )); then
    echo "Usage: sudo SECS=2..180 STREAMS=1..8 bash $0 [--pgo] ALPHA | --relay-only BASE RELAY" >&2
    exit 2
fi
# Do not widen an inherited affinity mask, even when running as root.
if [[ -v RELAY_CPU ]] && ! awk -v cpu="$RELAY_CPU" '
    /^Cpus_allowed_list:/ {
        n = split($2, ranges, ",")
        for (i = 1; i <= n; ++i) {
            k = split(ranges[i], bounds, "-")
            if (bounds[1] <= cpu && cpu <= bounds[k]) allowed = 1
        }
    }
    END { exit !allowed }
' /proc/self/status; then
    echo "RELAY_CPU=$RELAY_CPU is outside the allowed CPU list" >&2
    exit 2
fi
bin=$(realpath -e "$1")
relay_bin=$bin
if [[ -n $relay_path ]]; then relay_bin=$(realpath -e "$relay_path"); fi
helper=$(realpath -e "$(dirname "$0")/bench-cascade.mjs")
export bin relay_bin helper SECS STREAMS pgo

lab() {
    local relay_first relay_second pid hz page_size size=16m
    local -a pids=()
    if (( pgo )); then size=64m; fi
    hz=$(getconf CLK_TCK)
    page_size=$(getconf PAGESIZE)
    mount -t tmpfs -o "mode=0700,size=$size" tmpfs /run
    cd /run
    if (( pgo )); then export LLVM_PROFILE_FILE=/run/helper-%m.profraw; fi
    mkdir netns
    for n in client relay exit; do
        ip netns add "$n"
        ip -n "$n" link set lo up
    done
    ip netns exec relay sysctl -qw net.ipv6.conf.all.forwarding=1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj '/CN=Lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
        -keyout ca.key -out ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=lab.test' \
        -keyout link.key -out link.csr
    echo 'subjectAltName=IP:2001:db8:1::1,IP:2001:db8:2::1,IP:2001:db8:2::2' >link.ext
    openssl x509 -req -in link.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -days 1 -extfile link.ext -out link.pem

    ready() {
        for _ in {1..100}; do
            if ip netns exec "$1" ss -6Hn"$2" "sport = :$3" | grep -q .; then return; fi
            sleep 0.05
        done
        echo "No listener on $1 port $3" >&2
        exit 1
    }

    up() {
        if (( pgo )); then export LLVM_PROFILE_FILE="/run/$2.profraw"; fi
        local program=$bin
        local -a pin=()
        if [[ $1 == relay ]]; then
            program=$relay_bin
            if [[ -v RELAY_CPU ]]; then pin=(taskset -c "$RELAY_CPU"); fi
        fi
        exec ip netns exec "$1" "${pin[@]}" "$program" up "/run/$2.toml" --interface "$3"
    }

    hop() {
        local i=$1 left=$2 right=$3 delay=$4 transport=$5 n dev id
        ip link add "l$i" type veth peer name "r$i"
        for n in "$left" "$right"; do
            if [[ $n == "$left" ]]; then dev=l$i; id=2; else dev=r$i; id=1; fi
            ip link set "$dev" netns "$n"
            ip -n "$n" -6 addr add "2001:db8:$i::$id/64" dev "$dev" nodad
            ip -n "$n" link set "$dev" up
            ip netns exec "$n" tc qdisc add dev "$dev" root netem limit 4096 delay "$delay"ms
            "$bin" genkey --output "$dev.key" >/dev/null
        done
        # Keep addresses, interfaces and profile names tied to the traffic path.
        # Only the initiator of the second HTTP/2 connection changes.
        local listener=$right dialer=$left srv=r$i cli=l$i host=1
        local left_port='' right_port='listen_port = 51820'
        if [[ $i == 2 && $SECOND_DIALER == exit ]]; then
            listener=$left dialer=$right srv=l$i cli=r$i host=2
            # The first listener already owns UDP port 51820 on the relay.
            left_port='listen_port = 51821' right_port=''
        fi
        cat >"r$i.toml" <<EOF
[interface]
private_key_file = "/run/r$i.key"
$right_port
address = ["fd77:$i::1/64"]
[[peer]]
public_key = "$("$bin" pubkey <"l$i.key")"
allowed_ips = ["fd77:1::2/128"]
EOF
        cat >"l$i.toml" <<EOF
[interface]
private_key_file = "/run/l$i.key"
$left_port
address = ["fd77:$i::2/128"]
[[peer]]
public_key = "$("$bin" pubkey <"r$i.key")"
allowed_ips = ["fd77:2::1/128"]
EOF
        if [[ $transport == udp ]]; then
            cat >>"l$i.toml" <<EOF
transport = "udp"
endpoint = "[2001:db8:$i::1]:51820"
EOF
        else
            cat >>"$srv.toml" <<EOF
[https]
listen = "[2001:db8:$i::$host]:8443"
cert_file = "/run/link.pem"
key_file = "/run/link.key"
EOF
            cat >>"$cli.toml" <<EOF
transport = "https"
https_endpoint = "[2001:db8:$i::$host]:8443"
https_ca_file = "/run/ca.pem"
https_framing = "h2"
EOF
        fi
        up "$listener" "$srv" "srv$i" >&2 &
        pids+=("$!")
        if [[ $i == 1 ]]; then
            relay_first=$!
        elif [[ $listener == relay ]]; then
            relay_second=$!
        fi
        if [[ $transport == udp ]]; then
            ready "$listener" lu 51820
        else
            ready "$listener" lt 8443
        fi
        up "$dialer" "$cli" "cli$i" >&2 &
        pids+=("$!")
        if [[ $dialer == relay ]]; then relay_second=$!; fi
    }
    hop 2 relay exit 11 h2
    # A listening server can still be setting up its TUN.
    local listener=exit destination=fd77:1::2/128
    if [[ $SECOND_DIALER == exit ]]; then listener=relay destination=fd77:2::1/128; fi
    # $1 is the destination inside the server's namespace.
    # shellcheck disable=SC2016
    timeout 5 ip netns exec "$listener" bash -c '
        until ip -6 route replace "$1" dev srv2 2>/dev/null; do sleep 0.05; done' _ "$destination"
    hop 1 client relay 2 "$FIRST_HOP"
    timeout 15 ip netns exec client bash -c '
        until ping -6 -n -c 1 -W 1 fd77:2::1 >/dev/null 2>&1; do sleep 0.1; done'
    ip netns exec "$SECOND_DIALER" ss -6Hnt state established 'dport = :8443' | grep -q .
    if [[ $FIRST_HOP == udp ]]; then
        local listeners connections filter='sport = :8443'
        if [[ $SECOND_DIALER == exit ]]; then filter+=' and not src [2001:db8:2::2]'; fi
        listeners=$(ip netns exec relay ss -Hnlt "$filter")
        connections=$(ip netns exec client ss -Hnt 'dport = :8443')
        if [[ -n $listeners || -n $connections ]]; then
            echo "Unexpected TCP socket on UDP first hop" >&2
            exit 1
        fi
    else
        ip netns exec client ss -6Hnt state established 'dport = :8443' | grep -q .
    fi
    if [[ -v RELAY_CPU ]]; then
        for pid in "$relay_first" "$relay_second"; do
            if ! grep -Eq "^Cpus_allowed_list:[[:space:]]+$RELAY_CPU$" "/proc/$pid/status"; then
                echo "Unexpected relay CPU affinity" >&2
                exit 1
            fi
        done
        echo "RELAY_CPU=$RELAY_CPU" >&2
    fi
    echo "FIRST_HOP=$FIRST_HOP" >&2
    echo "SECOND_DIALER=$SECOND_DIALER" >&2
    ip netns exec exit node "$helper" echo &
    ready exit u 43129
    # Open relay interface counters before ip switches to the client's network namespace.
    local relay_net="/proc/$relay_first/net/dev"
    [[ -r $relay_net ]] || relay_net=/dev/null
    for direction in up down; do
        ip netns exec exit iperf3 -s -1 -6 -B fd77:2::1 -J >/dev/null &
        server=$!
        ready exit lt 5201
        ip netns exec client node "$helper" "$direction" "$SECS" "$STREAMS" \
            3<"/proc/$relay_first/stat" 4<"/proc/$relay_second/stat" 5<"$relay_net" <<<"$hz $page_size"
        wait "$server"
    done
    if (( pgo )); then
        # LLVM flushes profiles on normal exit. Reap all four even if one fails.
        local status=0
        kill -TERM "${pids[@]}" || status=1
        for pid in "${pids[@]}"; do wait "$pid" || status=1; done
        return "$status"
    fi
}

run_lab() {
    if (( ! pgo )); then lab; return; fi
    # Reserve stdout for tar. Do not inherit an archive descriptor in the children.
    lab >&2
    local file profiles=(r1.profraw l1.profraw r2.profraw l2.profraw)
    for file in "${profiles[@]}"; do
        if [[ -L $file || ! -f $file || ! -s $file || $(stat -c %h "$file") != 1 ]]; then
            echo "Missing or invalid PGO profile: $file" >&2
            return 1
        fi
    done
    TAR_OPTIONS='' tar -cf - -- "${profiles[@]}"
}

# Bash is PID 1. Its exit tears down all helpers and disposable keys together.
exec timeout -k 3 "$((SECS * 2 + 60))" unshare --net --mount --pid --fork \
    --mount-proc --propagation private --kill-child=KILL \
    bash -euo pipefail -c "$(declare -f lab run_lab); run_lab"
