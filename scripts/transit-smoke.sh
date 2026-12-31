#!/usr/bin/env bash
# Root-only Linux smoke test. Needs iproute2, nft, ping, OpenBSD nc and OpenSSL.
# Usage: sudo bash scripts/transit-smoke.sh bridge|relay /path/to/release
set -euo pipefail
umask 077
ulimit -c 0
usage() {
    echo "Usage: sudo bash $0 bridge|relay BIN_DIR [--measure CPU [--udp-receive-mib 1..4] [--rate-mbps TOTAL]]" >&2
    exit 2
}
[[ $# -ge 2 && ( $1 == bridge || $1 == relay ) ]] || usage
mode=$1
bin=$2
shift 2
cpu='' mib='' rate=0
if (( $# )); then
    [[ $# -ge 2 && $1 == --measure && $2 =~ ^(0|[1-9][0-9]{0,4})$ ]] || usage
    cpu=$2
    shift 2
    while (( $# )); do
        [[ $# -ge 2 ]] || usage
        case $1 in
            --udp-receive-mib) [[ -z $mib && $2 =~ ^[1-4]$ ]] || usage; mib=$2 ;;
            --rate-mbps) [[ $rate == 0 && $2 =~ ^[1-9][0-9]{0,5}$ ]] || usage; rate=$2 ;;
            *) usage ;;
        esac
        shift 2
    done
fi
[[ $EUID == 0 ]] || { echo 'Root required for network namespaces' >&2; exit 2; }
if [[ -n $cpu ]]; then
    # Only measurements go to stdout. Keep setup and child logs on stderr.
    exec 3>&1 >&2
fi
bin=$(realpath -e -- "$bin")
for program in "$bin/alpha" "$bin/alpha-$mode"; do
    [[ -x $program && -f $program ]] || { echo "Missing $program" >&2; exit 2; }
done
export mode bin cpu mib rate

lab() {
    local n server caller=exit listener=middle server_ip=2001:db8::1 mid path_suffix
    mount -t tmpfs -o mode=0700,size=16m tmpfs /run
    cd /run
    mkdir netns
    for n in router middle exit; do
        ip netns add "$n"
        ip -n "$n" link set lo up
    done
    link() {
        ip link add near type veth peer name far
        ip link set near netns "$1"
        ip link set far netns "$2"
        ip -n "$1" link set near up
        ip -n "$2" link set far up
    }
    link router middle
    link middle exit
    ip -n router addr add 192.0.2.2/30 dev near
    ip -n middle addr add 192.0.2.1/30 dev far
    ip -n middle addr add 2001:db8::1/64 dev near nodad
    ip -n exit addr add 2001:db8::2/64 dev far nodad
    local -a pin=() queue=()
    if [[ -n $cpu ]]; then
        pin=(taskset -c "$cpu")
        if [[ -n $mib ]]; then queue=(--udp-receive-mib "$mib"); fi
        ip netns exec router tc qdisc add dev near root netem limit 4096 delay 2ms
        ip netns exec middle tc qdisc add dev far root netem limit 4096 delay 2ms
        ip netns exec middle tc qdisc add dev near root netem limit 4096 delay 15ms
        ip netns exec exit tc qdisc add dev far root netem limit 4096 delay 15ms
    fi
    # No kernel forwarding or cleartext inner IP on the transit links.
    ip netns exec middle nft -f - <<'NFT'
table inet check {
    counter leaks {}
    counter upstream {}
    counter downstream {}
    chain outer {
        ip6 saddr 2001:db8::1 ip6 daddr 2001:db8::2 meta l4proto tcp counter name upstream
        ip6 saddr 2001:db8::2 ip6 daddr 2001:db8::1 meta l4proto tcp counter name downstream
        ip saddr { 10.92.0.0/24, 10.93.0.0/24 } counter name leaks drop
        ip daddr { 10.92.0.0/24, 10.93.0.0/24 } counter name leaks drop
    }
    chain in { type filter hook prerouting priority raw; jump outer; }
    chain out { type filter hook output priority raw; jump outer; }
    chain noforward { type filter hook forward priority 0; policy drop; }
}
NFT

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj '/CN=Lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
        -keyout ca.key -out ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj '/CN=exit.test' -keyout link.key -out link.csr
    echo 'subjectAltName=IP:2001:db8::1,DNS:exit.test' >link.ext
    openssl x509 -req -in link.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -days 1 -extfile link.ext -out link.pem
    path_suffix=$(openssl rand -hex 16)
    printf '/%s\n' "$path_suffix" >path
    for n in router exit ingress egress; do
        "$bin/alpha" genkey --output "$n.key" >/dev/null
        "$bin/alpha" genpqkey --output "$n.pq" >/dev/null
    done

    profile() {
        local me=$1 address=$2 peer=$3 allowed=$4 port=$5
        cat >"$me.toml" <<EOF
[interface]
private_key_file = "/run/$me.key"
pq_private_key_file = "/run/$me.pq"
address = ["$address"]
mtu = 1380
$port
[[peer]]
public_key = "$("$bin/alpha" pubkey <"$peer.key")"
pq_public_key = "$("$bin/alpha" pqpubkey <"$peer.pq")"
allowed_ips = ["$allowed/32"]
EOF
    }

    if [[ $mode == bridge ]]; then
        profile ingress 10.92.0.1/24 router 10.92.0.2 'listen_port = 51821'
        profile egress 10.93.0.1/24 exit 10.93.0.2 'listen_port = 18443'
        profile router 10.92.0.2/32 ingress 10.93.0.2 ''
        profile exit 10.93.0.2/32 egress 10.92.0.2 ''
        cat >>exit.toml <<EOF
transport = "https"
https_endpoint = "[2001:db8::1]:18443"
https_path = "$(cat path)"
https_ca_der = "$(openssl x509 -in ca.pem -outform DER | openssl base64 -A)"
https_framing = "h2"
EOF
        server=egress
    else
        # Pin the initiator's socket directly. No port translation on the router.
        profile router 10.92.0.2/32 exit 10.93.0.2 'udp_source_port = 51822'
        profile exit 10.93.0.2/32 router 10.92.0.2 'listen_port = 18443'
        caller=middle listener=exit server=exit server_ip=2001:db8::2
    fi
    cat >>router.toml <<'EOF'
transport = "udp"
endpoint = "192.0.2.1:51821"
EOF
    cat >>"$server.toml" <<EOF
[https]
listen = "[$server_ip]:18443"
cert_file = "/run/link.pem"
key_file = "/run/link.key"
path = "$(cat path)"
http2 = true
EOF

    ready() {
        for _ in {1..100}; do
            if ip netns exec "$1" ss -Hn"$2" "sport = :$3" | grep -q .; then return; fi
            sleep 0.05
        done
        echo "No $1 listener on port $3" >&2
        return 1
    }
    start_mid() {
        if [[ $mode == bridge ]]; then
            ip netns exec middle "${pin[@]}" "$bin/alpha-bridge" "${queue[@]}" \
                --udp /run/ingress.toml --https /run/egress.toml &
        else
            ip netns exec middle "${pin[@]}" "$bin/alpha-relay" "${queue[@]}" \
                --udp-bind 192.0.2.1:51821 --udp-peer 192.0.2.2:51822 \
                --https-peer '[2001:db8::2]:18443' --tls-name exit.test \
                --ca-file /run/ca.pem --path-file /run/path &
        fi
        mid=$!
        ready middle 4au 51821
    }

    if [[ $mode == bridge ]]; then
        "$bin/alpha-bridge" --check --udp /run/ingress.toml --https /run/egress.toml
        start_mid
        ready middle 6lt 18443
    fi
    ip netns exec exit "$bin/alpha" up /run/exit.toml --interface back &
    if [[ $mode == relay ]]; then
        ready exit 6lt 18443
        # The responder, unlike the initiator, installs no client routes.
        timeout 5 ip netns exec exit bash -c \
            'until ip route add 10.92.0.2/32 dev back 2>/dev/null; do sleep 0.05; done'
        start_mid
    fi
    ip netns exec router "$bin/alpha" up /run/router.toml --interface front &
    if [[ $mode == relay ]]; then ready router 4au 51822; fi

    wire_bytes() {
        ip netns exec middle nft list counter inet check "$1" | awk '$1 == "packets" {print $4}'
    }
    transfer() {
        local sender=$1 src=$2 target=$3 dst=$4 counter=$5 receiver before after
        # Use independent TCP connections. A half-close in duplex nc can
        # otherwise discard a pending write when the faster peer exits.
        head -c 260127 /dev/urandom >sent
        before=$(wire_bytes "$counter")
        timeout 12 ip netns exec "$target" nc -4ndl "$dst" 41413 </dev/null >received &
        receiver=$!
        ready "$target" 4lt 41413
        timeout 10 ip netns exec "$sender" nc -4nN -s "$src" "$dst" 41413 <sent >/dev/null
        wait "$receiver"
        cmp sent received
        # An idle TCP/IPv6 connection alone does not prove it carried the data.
        after=$(wire_bytes "$counter")
        (( after - before >= 260127 ))
    }
    check_path() {
        local interfaces
        timeout 45 ip netns exec router bash -c \
            'until ping -4qn -c1 -W1 10.93.0.2 >/dev/null 2>&1; do sleep 0.1; done'
        ip -n router route get 10.93.0.2 | grep -q 'dev front '
        ip -n exit route get 10.92.0.2 | grep -q 'dev back '
        ip netns exec "$caller" ss -6Hnt state established 'dport = :18443' | grep -q .
        ip netns exec "$listener" ss -6Hnt state established 'sport = :18443' | grep -q .
        interfaces=$(ip -n middle link show type tun)
        [[ -z $interfaces ]]
        transfer router 10.92.0.2 exit 10.93.0.2 upstream
        transfer exit 10.93.0.2 router 10.92.0.2 downstream
        [[ $(wire_bytes leaks) == 0 ]]
        echo "$mode: ping, TCP/IPv6, bidirectional TCP payloads and no inner address leakage OK"
    }
    check_path
    rcv_errors() {
        ip netns exec middle cat /proc/net/snmp | awk '
            $1 == "Udp:" && $2 == "InDatagrams" {
                for (i=2;i<=NF;i++) if ($i=="RcvbufErrors") col=i
            }
            $1 == "Udp:" && $2 ~ /^[0-9]/ && col {print $col; found=1}
            END {if (!found) exit 1}'
    }
    measure() {
        local streams=$1 flow=$2 wire=upstream server_pid ping_pid limit before errors start t0 t1 elapsed
        local opts=()
        if [[ $flow == down ]]; then opts+=(-R); wire=downstream; fi
        if (( rate )); then opts+=(-b "$((rate * 1000000 / streams))"); fi
        ip netns exec exit iperf3 -s -1 -4 -B 10.93.0.2 -J >server &
        server_pid=$!
        ready exit 4lt 5201
        limit=$(ip netns exec middle ss -4Huanm 'sport = :51821' | sed -nE 's/.*rb([0-9]+),.*/\1/p')
        local label="$mode $flow ($streams TCP streams)"
        [[ $limit =~ ^[1-9][0-9]*$ ]] || { echo "$label: missing or ambiguous receive buffer size" >&2; return 1; }
        before=$(wire_bytes "$wire")
        errors=$(rcv_errors)
        ip netns exec router ping -n -i .1 -w 11 -W1 10.93.0.2 >pings &
        ping_pid=$!
        start=$(cut -d' ' -f1 /proc/uptime)
        t0=$(awk '{print $14+$15}' "/proc/$mid/stat")
        timeout -k 2 20 ip netns exec router iperf3 -c 10.93.0.2 -4 -B 10.92.0.2 \
            -J -P "$streams" -t 7 -O 1 "${opts[@]}" >client
        t1=$(awk '{print $14+$15}' "/proc/$mid/stat")
        elapsed=$(awk -v start="$start" '{print $1-start}' /proc/uptime)
        kill -INT "$ping_pid" 2>/dev/null || :
        wait "$ping_pid" || :
        wait "$server_pid"
        local lost carried
        lost=$(rcv_errors)
        carried=$(wire_bytes "$wire")
        [[ $(wire_bytes leaks) == 0 ]] || { echo "$label: unexpected traffic outside the tunnel" >&2; return 1; }
        (( lost >= errors )) || { echo "$label: UDP error counter decreased" >&2; return 1; }
        (( carried > before )) || { echo "$label: IPv6 transit byte count did not increase" >&2; return 1; }
        # Ignore the one-second warmup by ICMP sequence, including missed replies.
        sed -nE 's/.*icmp_seq=([0-9]+).*time[=<]([0-9.]+) ms.*/\1 \2/p' pings |
            awk '$1>10 {print $2}' | sort -n | jq -s . >rtt
        jq -ec --arg mode "$mode" --arg flow "$flow" --argjson cpu "$cpu" \
            --argjson streams "$streams" --argjson rate "$rate" --argjson buf "$limit" \
            --argjson lost "$((lost-errors))" --argjson bytes "$((carried-before))" \
            --argjson clock "$(getconf CLK_TCK)" --argjson ticks "$((t1-t0))" \
            --argjson elapsed "$elapsed" --slurpfile rtt rtt '
            $rtt[0] as $ping | ($ping|length) as $n |
            select($n>=10 and .end.sum_received.bytes>0 and $elapsed>0 and $buf>0) |
            {mode:$mode, flow:$flow, streams:$streams, limit_mbps:$rate,
             rxbuf:$buf, udp_lost:$lost, transit_bytes:$bytes, cpu_id:$cpu,
             cpu:($ticks*100/($clock*$elapsed)), samples:$n, p95:$ping[($n*0.95|ceil)-1],
             mbps:(.end.sum_received.bits_per_second/1e6),
             retransmits:.end.sum_sent.retransmits}' client >&3 || {
            echo "$label: incomplete throughput or latency sample" >&2
            return 1
        }
    }
    if [[ -n $cpu ]]; then
        grep -Eq "^Cpus_allowed_list:[[:space:]]+$cpu$" "/proc/$mid/status"
        for n in 1 4; do
            measure "$n" up
            measure "$n" down
        done
        return
    fi
    kill -TERM "$mid"
    wait "$mid" || [[ $? == 143 ]]
    ip -n router route get 10.93.0.2 | grep -q 'dev front '
    local status=0
    ip netns exec router ping -4qn -c2 -W1 10.93.0.2 >/dev/null || status=$?
    [[ $status == 1 ]] || { echo 'Expected loss after stopping transit' >&2; return 1; }
    echo "$mode: no route around stopped transit"
    start_mid
    if [[ $mode == bridge ]]; then
        # Reconnecting HTTP/2 alone retains the previous Alpha session.
        # Like deploy/network.sh echo, arm the exit initiator's dead-peer timer.
        ip netns exec exit ping -4qn -I back -i4 -c11 -W1 10.92.0.2 >/dev/null &
    fi
    check_path
    echo "$mode: recovered without restarting the endpoints"
}

# Root runs only disposable processes inside the new PID and network namespaces.
exec timeout -k 3 150 unshare --net --mount --pid --fork --mount-proc \
    --propagation private --kill-child=KILL bash -euo pipefail -c "$(declare -f lab); lab"
