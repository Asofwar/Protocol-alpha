#!/usr/bin/env bash
# End-to-end test of the HTTPS transport (`ROADMAP.md` T-13.5, T-13.6,
# `SPEC.md` §12):
#   a. the tunnel works over UDP while UDP is open;
#   a1. a client whose HTTPS server name does not resolve starts over UDP all
#      the same; once the name has an address, that address gets a route
#      around the tunnel, and the running client can fall back to it (b0);
#   b. with the server's UDP port dropped by nft, a client started in
#      `transport = "auto"` falls back to HTTPS and the tunnel works again:
#      with the default framing (server `http2` on, client `https_framing`
#      `auto`) over HTTP/2, then with `https_framing = "websocket"` over the
#      WebSocket;
#   c. active probes on 443 over HTTP/1.1 and over HTTP/2 (ALPN h2) get an
#      ordinary static site, and a TCP connect to the UDP port gets nothing.
# Requires root privileges (`sudo`), `iproute2`, `iputils-ping`, `nftables`,
# `openssl`, `curl` and `python3`. Not part of `cargo test`.
#
# The test CA and server certificate are generated in a temporary directory
# and removed on exit; the client trusts them through `https_ca_file`.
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
ALPHA_BIN="$(cd "$(dirname "$ALPHA_BIN")" && pwd)/$(basename "$ALPHA_BIN")"

for tool in nft openssl curl python3 ss ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is required" >&2
        exit 1
    fi
done

WORKDIR="$(mktemp -d /tmp/alpha-https-XXXXXX)"
NS_SRV="alpha-https-srv"
NS_CLI="alpha-https-cli"
SRV_IP="198.51.100.1"
CLI_IP="198.51.100.2"
# The HTTPS server name of step a1 and its address, another one than SRV_IP.
LATE_NAME="vpn.alpha.test"
LATE_IP="198.51.100.9"
UDP_PORT=51820
TUN_SRV_IP="10.77.0.1"
# Upper bound for the fallback: two Init messages `REKEY_TIMEOUT` (5 s plus
# jitter) apart, the supervisor step (1 s), TLS + WebSocket setup and the
# handshake over HTTPS take about 7 s; the rest is slack for slow CI runners.
FALLBACK_LIMIT_SECS=45
SRV_PID=""
CLI_PID=""
FAILED=0

cleanup() {
    set +e
    if [[ -n "$CLI_PID" ]]; then kill -TERM "$CLI_PID" 2>/dev/null || true; fi
    if [[ -n "$SRV_PID" ]]; then kill -TERM "$SRV_PID" 2>/dev/null || true; fi
    wait 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    ip netns del "$NS_SRV" 2>/dev/null || true
    rm -rf "$WORKDIR" "/etc/netns/$NS_CLI"
}
trap cleanup EXIT

pass() {
    echo "PASS: $*"
}

fail() {
    echo "FAIL: $*" >&2
    FAILED=1
}

# Prints the logs and stops: later steps depend on the failed one.
fatal() {
    fail "$*"
    for log in "$WORKDIR"/srv.log "$WORKDIR"/cli*.log; do
        [[ -f "$log" ]] || continue
        echo "---- $(basename "$log") (last 40 lines) ----" >&2
        tail -n 40 "$log" >&2 || true
    done
    exit 1
}

in_srv() {
    ip netns exec "$NS_SRV" "$@"
}

in_cli() {
    ip netns exec "$NS_CLI" "$@"
}

# Packets counted by a named nft counter in the server namespace.
counter() {
    in_srv nft list counter inet alpha_e2e "$1" | awk '/packets/ { for (i = 1; i < NF; i++) if ($i == "packets") print $(i + 1) }'
}

# Established TCP connections from the client to the server's port 443.
https_conns() {
    in_cli ss -Htn state established "( dport = :443 )" | grep -c "${1:-$SRV_IP}:443" || true
}

# Waits until `ping` through the tunnel answers; prints the seconds waited.
wait_for_ping() {
    local limit="$1" start now
    start="$(date +%s)"
    while true; do
        if in_cli ping -c 1 -W 1 "$TUN_SRV_IP" >/dev/null 2>&1; then
            now="$(date +%s)"
            echo $((now - start))
            return 0
        fi
        now="$(date +%s)"
        if ((now - start >= limit)); then
            return 1
        fi
        sleep 0.5
    done
}

start_client() {
    local config="$1" log="$2"
    # Not through `in_cli`: a backgrounded function would leave `$!` naming
    # a subshell instead of the client process. Debug for the library shows
    # `https transport connected ... framing=...`.
    RUST_LOG="info,alpha_cli=debug" ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$config" \
        --interface alpha-hc >"$log" 2>&1 &
    CLI_PID=$!
    for _ in $(seq 1 50); do
        if in_cli ip link show alpha-hc >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    fatal "client tunnel interface did not come up"
}

stop_client() {
    kill -TERM "$CLI_PID" 2>/dev/null || true
    wait "$CLI_PID" 2>/dev/null || true
    CLI_PID=""
    for _ in $(seq 1 50); do
        if ! in_cli ip link show alpha-hc >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    fatal "client tunnel interface did not go away"
}

# check_https_tunnel LOG FRAMING [IP]: the running client reached the server
# (at IP, by default SRV_IP) over HTTPS, pings go over TCP to :443 and not over UDP, and every HTTPS
# connection in LOG used FRAMING (`h2` or `websocket`).
check_https_tunnel() {
    local log="$1" framing="$2" tcp_before udp_before tcp_after udp_after conns connected
    tcp_before="$(counter tcp_in)"
    udp_before="$(counter udp_in)"
    in_cli ping -c 5 -i 0.2 -W 2 "$TUN_SRV_IP" >/dev/null || fail "ping over HTTPS lost packets"
    tcp_after="$(counter tcp_in)"
    udp_after="$(counter udp_in)"
    conns="$(https_conns "${3:-$SRV_IP}")"
    if ((conns == 1)) && ((tcp_after > tcp_before)) && ((udp_after == udp_before)); then
        pass "tunnel uses HTTPS (1 TCP connection to :443, $((tcp_after - tcp_before)) TCP packets for 5 pings)"
    else
        fail "expected HTTPS: conns=$conns tcp_in $tcp_before->$tcp_after udp_in $udp_before->$udp_after"
    fi
    if grep -q "moving tunnel to HTTPS transport" "$log"; then
        pass "client log reports the move to HTTPS ($(counter udp_dropped) UDP packets dropped)"
    else
        fail "client log does not report the move to HTTPS"
    fi
    # The supervisor reports a confirmed session on its next one-second tick.
    grep -q 'tunnel interface is up' "$log" || fail "missing TUN setup in client log"
    for _ in $(seq 1 30); do
        if grep -q 'tunnel session ready' "$log"; then
            break
        fi
        sleep 0.1
    done
    grep -q 'tunnel session ready' "$log" || fail "missing confirmed session in client log"
    # tracing prints the field as framing=h2 or framing="h2".
    local pattern="framing=\"?$framing\"?( |\$)"
    connected="$(grep "https transport connected" "$log" || true)"
    if [[ -z "$connected" ]]; then
        fail "client log has no 'https transport connected' line"
    elif grep -Eviq "$pattern" <<<"$connected"; then
        fail "an HTTPS connection did not use framing $framing: $(grep -Evi "$pattern" <<<"$connected" | head -n 1)"
    else
        pass "client log shows framing=$framing for $(wc -l <<<"$connected") HTTPS connection(s)"
    fi
}

# ---------------------------------------------------------------------------
# Namespaces and veth link.
ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-hsrv type veth peer name veth-hcli
ip link set veth-hsrv netns "$NS_SRV"
ip link set veth-hcli netns "$NS_CLI"

ip -n "$NS_SRV" addr add "$SRV_IP/24" dev veth-hsrv
ip -n "$NS_SRV" addr add "$LATE_IP/24" dev veth-hsrv
ip -n "$NS_SRV" link set veth-hsrv up
ip -n "$NS_SRV" link set lo up

ip -n "$NS_CLI" addr add "$CLI_IP/24" dev veth-hcli
ip -n "$NS_CLI" link set veth-hcli up
ip -n "$NS_CLI" link set lo up

# `ip netns exec` puts these files over the ones in /etc: names come from
# `hosts` only, a question to the DNS server is refused at once.
mkdir -p "/etc/netns/$NS_CLI"
echo "127.0.0.1 localhost" >"/etc/netns/$NS_CLI/hosts"
echo "nameserver 127.0.0.1" >"/etc/netns/$NS_CLI/resolv.conf"

# Packet counters on the server's input; the UDP drop rule is added later.
in_srv nft -f - <<EOF
table inet alpha_e2e {
    counter udp_in {}
    counter udp_dropped {}
    counter tcp_in {}
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport $UDP_PORT counter name udp_in
        tcp dport 443 counter name tcp_in
    }
}
EOF

# ---------------------------------------------------------------------------
# Throwaway CA and server certificate for the server's IP address and name.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=Alpha E2E Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$WORKDIR/ca.key" -out "$WORKDIR/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$SRV_IP" \
    -keyout "$WORKDIR/srv-tls.key" -out "$WORKDIR/srv-tls.csr" 2>/dev/null
cat >"$WORKDIR/srv-tls.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:$SRV_IP,DNS:$LATE_NAME
EOF
openssl x509 -req -in "$WORKDIR/srv-tls.csr" -CA "$WORKDIR/ca.pem" -CAkey "$WORKDIR/ca.key" \
    -CAcreateserial -days 2 -extfile "$WORKDIR/srv-tls.ext" \
    -out "$WORKDIR/srv-tls.pem" 2>/dev/null

# A tiny decoy site with a recognisable page.
SITE_MARKER="Welcome to the garden club $(openssl rand -hex 6)"
mkdir -p "$WORKDIR/site"
cat >"$WORKDIR/site/index.html" <<EOF
<!doctype html>
<html><head><title>Garden club</title></head>
<body><h1>$SITE_MARKER</h1></body></html>
EOF

# ---------------------------------------------------------------------------
# Keys and configs.
"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
"$ALPHA_BIN" genpsk --output "$WORKDIR/shared.psk"
SRV_PUB="$("$ALPHA_BIN" pubkey <"$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey <"$WORKDIR/cli.key")"

# `[https] http2` is left at its default (on): ALPN h2, http/1.1.
cat >"$WORKDIR/srv.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/srv.key"
listen_port = $UDP_PORT
address = ["$TUN_SRV_IP/24"]
mtu = 1380
padding = "bucket"

[https]
listen = "0.0.0.0:443"
cert_file = "$WORKDIR/srv-tls.pem"
key_file = "$WORKDIR/srv-tls.key"
site_dir = "$WORKDIR/site"

[[peer]]
public_key = "$CLI_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.2/32"]
keepalive = 25
EOF

cat >"$WORKDIR/cli.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/cli.key"
address = ["10.77.0.2/32"]
mtu = 1380
padding = "bucket"

[[peer]]
public_key = "$SRV_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["$TUN_SRV_IP/32"]
endpoint = "$SRV_IP:$UDP_PORT"
https_endpoint = "$SRV_IP:443"
https_ca_file = "$WORKDIR/ca.pem"
transport = "auto"
keepalive = 25
EOF
# Exercise the WebSocket fallback with two overlapping routes. Linux
# already adds the TUN subnet. The other prefix includes the outside server.
{
    sed -e 's|^address = .*|address = ["10.77.0.2/24"]|' \
        -e 's|^allowed_ips = .*|allowed_ips = ["10.77.0.0/24", "198.51.100.0/26"]|' \
        "$WORKDIR/cli.toml"
    echo 'https_framing = "websocket"'
} >"$WORKDIR/cli-ws.toml"

# The tunnel takes the whole subnet of the servers.
sed -e 's|^allowed_ips = .*|allowed_ips = ["10.77.0.0/24", "198.51.100.0/26"]|' \
    -e "s|^https_endpoint = .*|https_endpoint = \"$LATE_NAME:443\"|" \
    "$WORKDIR/cli.toml" >"$WORKDIR/cli-late.toml"

"$ALPHA_BIN" check-config "$WORKDIR/srv.toml" >/dev/null
"$ALPHA_BIN" check-config "$WORKDIR/cli.toml" >/dev/null
"$ALPHA_BIN" check-config "$WORKDIR/cli-ws.toml" >/dev/null

RUST_LOG=info ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-hs \
    >"$WORKDIR/srv.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do
    if in_srv ss -Htln "( sport = :443 )" | grep -q ":443"; then
        break
    fi
    sleep 0.1
done
in_srv ss -Htln "( sport = :443 )" | grep -q ":443" || fatal "server is not listening on 443"

# ---------------------------------------------------------------------------
echo "== a. UDP open: the tunnel runs over UDP"
start_client "$WORKDIR/cli.toml" "$WORKDIR/cli-udp.log"
if secs="$(wait_for_ping 20)"; then
    pass "ping through the tunnel after ${secs}s"
else
    fatal "no ping through the tunnel over UDP"
fi
in_cli ping -c 3 -i 0.2 -W 2 "$TUN_SRV_IP" >/dev/null || fatal "ping over UDP lost packets"
udp_a="$(counter udp_in)"
tcp_a="$(counter tcp_in)"
if ((udp_a > 0)) && ((tcp_a == 0)) && [[ "$(https_conns)" -eq 0 ]]; then
    pass "tunnel uses UDP ($udp_a UDP packets to :$UDP_PORT, no TCP to :443)"
else
    fail "expected UDP only: udp_in=$udp_a tcp_in=$tcp_a https_conns=$(https_conns)"
fi

echo "== a1. The HTTPS server name resolves only after the start"
stop_client
start_client "$WORKDIR/cli-late.toml" "$WORKDIR/cli-late.log"
if secs="$(wait_for_ping 20)"; then
    pass "ping through the tunnel after ${secs}s without an address for $LATE_NAME"
else
    fatal "no tunnel over UDP while $LATE_NAME does not resolve"
fi
in_cli ip route get "$LATE_IP" | grep -q 'dev alpha-hc' || fail "$LATE_IP should lead into the tunnel"
echo "$LATE_IP $LATE_NAME" >>"/etc/netns/$NS_CLI/hosts"
for _ in $(seq 1 100); do
    if in_cli ip route get "$LATE_IP" | grep -q 'dev veth-hcli'; then
        break
    fi
    sleep 0.2
done
if in_cli ip route get "$LATE_IP" | grep -q 'dev veth-hcli'; then
    pass "$LATE_NAME was found and $LATE_IP leads around the tunnel"
else
    fatal "no route around the tunnel to $LATE_IP"
fi

# ---------------------------------------------------------------------------
echo "== b. UDP dropped: the client falls back to HTTPS (default framing: HTTP/2)"
# The drop rule goes first in the chain, so udp_in stops counting.
in_srv nft insert rule inet alpha_e2e input udp dport "$UDP_PORT" counter name udp_dropped drop
if in_cli ping -c 2 -W 1 "$TUN_SRV_IP" >/dev/null 2>&1; then
    fail "ping still answered with the server's UDP port dropped"
else
    pass "UDP tunnel is cut by nft drop"
fi
echo "== b0. The running client falls back to the address it found late"
if secs="$(wait_for_ping "$FALLBACK_LIMIT_SECS")"; then
    pass "ping through the tunnel again after ${secs}s (limit ${FALLBACK_LIMIT_SECS}s)"
else
    fatal "tunnel did not move to $LATE_NAME within ${FALLBACK_LIMIT_SECS}s"
fi
check_https_tunnel "$WORKDIR/cli-late.log" h2 "$LATE_IP"

echo "== b. A fresh start with UDP dropped"
# A client starting in a network that drops UDP: with no session, two Init
# messages go unanswered and it moves to HTTPS (`SPEC.md` §12.8). A session
# that was already up and carries data notices by the dead peer rule
# (`SPEC.md` §5) in about 20-25 s; this step covers the fresh start.
stop_client
start_client "$WORKDIR/cli.toml" "$WORKDIR/cli-h2.log"
if secs="$(wait_for_ping "$FALLBACK_LIMIT_SECS")"; then
    pass "ping through the tunnel again after ${secs}s (limit ${FALLBACK_LIMIT_SECS}s)"
else
    fatal "tunnel did not come up over HTTPS within ${FALLBACK_LIMIT_SECS}s"
fi
# `https_framing` defaults to `auto` and the server offers h2: HTTP/2.
check_https_tunnel "$WORKDIR/cli-h2.log" h2

# Keep the same server and running client, but remove the address bound to
# the established TCP socket. A fresh connection must use the new uplink.
echo "== b1. HTTP/2 recovers when the client changes its address"
prior_connects="$(grep -c 'https transport connected' "$WORKDIR/cli-h2.log" || true)"
ip -n "$NS_CLI" addr del "$CLI_IP/24" dev veth-hcli
ip -n "$NS_CLI" addr add 198.51.100.3/24 dev veth-hcli
if secs="$(wait_for_ping 12)"; then
    if (($(grep -c 'https transport connected' "$WORKDIR/cli-h2.log" || true) <= prior_connects)); then
        fail "address changed without a new HTTPS connection"
    fi
    pass "HTTPS restored after $secs seconds without a client restart"
else
    fatal "tunnel stayed on the previous client address"
fi
check_https_tunnel "$WORKDIR/cli-h2.log" h2

echo "== b2. UDP dropped, https_framing = \"websocket\": the client falls back to the WebSocket"
stop_client
start_client "$WORKDIR/cli-ws.toml" "$WORKDIR/cli-ws.log"
if secs="$(wait_for_ping "$FALLBACK_LIMIT_SECS")"; then
    pass "ping through the tunnel again after ${secs}s (limit ${FALLBACK_LIMIT_SECS}s)"
else
    fatal "tunnel did not come up over the WebSocket within ${FALLBACK_LIMIT_SECS}s"
fi
check_https_tunnel "$WORKDIR/cli-ws.log" websocket
in_cli ip route get "$SRV_IP" | grep 'dev veth-hcli' || fail "endpoint entered its own tunnel"
in_cli ip route get 198.51.100.5 | grep 'dev alpha-hc' || fail "split route missing"

echo "== b3. UDP dropped: alpha diagnose finds the HTTPS server in the config"
# No --https: the HTTPS server, its CA and the framing come from the peer's
# https_endpoint, https_ca_file and https_framing (`SPEC.md` §12.9).
if in_cli "$ALPHA_BIN" diagnose "$WORKDIR/cli.toml" --timeout-secs 3 >"$WORKDIR/diagnose.out" 2>&1; then
    pass "alpha diagnose exits with 0"
else
    fail "alpha diagnose failed: $(tail -n 3 "$WORKDIR/diagnose.out")"
fi
if grep -Eq '^https handshake +ok ' "$WORKDIR/diagnose.out" &&
    grep -q '^Verdict: UDP looks blocked' "$WORKDIR/diagnose.out"; then
    pass "diagnose: HTTPS handshake ok, verdict: UDP blocked"
else
    fail "diagnose output: $(cat "$WORKDIR/diagnose.out")"
fi

# ---------------------------------------------------------------------------
echo "== c. Active probing on 443 (HTTP/1.1 and HTTP/2) and on the UDP port"
probe() {
    # probe NAME VERSION PATH [curl args...]: VERSION is 1.1 or 2. Writes
    # NAME.hdr and NAME.body, prints the status and the HTTP version used.
    local name="$1" version="$2" path="$3"
    shift 3
    # Straight to the server, whatever proxy the environment names.
    in_cli curl -sS "--http$version" --noproxy '*' --max-time 10 --cacert "$WORKDIR/ca.pem" \
        -D "$WORKDIR/$name.hdr" -o "$WORKDIR/$name.body" -w '%{http_code} %{http_version}' \
        "$@" "https://$SRV_IP$path"
}

# Header names must be the same for every answer, and nothing may name the
# protocol or the software behind it.
header_names() {
    tail -n +2 "$1" | tr -d '\r' | cut -d: -f1 | LC_ALL=C tr '[:upper:]' '[:lower:]' | grep -v '^$' | sort
}

# probe_site VERSION: the decoy checks over HTTP/1.1 or HTTP/2 (ALPN h2).
probe_site() {
    local v="$1" p="h$1" got what
    echo "-- HTTP/$v"
    got="$(probe "$p-root" "$v" /)" || got="error"
    if [[ "$got" == "200 $v" ]] && grep -qF "$SITE_MARKER" "$WORKDIR/$p-root.body"; then
        pass "HTTP/$v GET / returns the decoy site (200)"
    else
        fail "HTTP/$v GET / returned '$got' without the decoy page"
    fi

    got="$(probe "$p-random" "$v" "/$(openssl rand -hex 12)")" || got="error"
    if [[ "$got" == "404 $v" ]]; then
        pass "HTTP/$v GET on a random path returns 404"
    else
        fail "HTTP/$v GET on a random path returned '$got'"
    fi

    if [[ "$v" == "1.1" ]]; then
        got="$(probe "$p-other" "$v" "/$(openssl rand -hex 12)" \
            -H "Connection: Upgrade" -H "Upgrade: websocket" \
            -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")" ||
            got="error"
        what="WebSocket upgrade"
    else
        # The HTTP/2 tunnel is a POST on the secret path; elsewhere it is
        # an ordinary request to the site.
        got="$(probe "$p-other" "$v" "/$(openssl rand -hex 12)" \
            -H "Content-Type: application/octet-stream" --data-binary "$(openssl rand -hex 32)")" ||
            got="error"
        what="POST"
    fi
    if [[ "$got" == "404 $v" ]]; then
        pass "HTTP/$v $what on a random path returns 404"
    else
        fail "HTTP/$v $what on a random path returned '$got'"
    fi

    if [[ ! -s "$WORKDIR/$p-root.hdr" || ! -s "$WORKDIR/$p-random.hdr" ||
        ! -s "$WORKDIR/$p-other.hdr" ]]; then
        fail "HTTP/$v not every probe got an answer to compare headers"
    elif [[ "$(header_names "$WORKDIR/$p-root.hdr")" == "$(header_names "$WORKDIR/$p-random.hdr")" ]] &&
        [[ "$(header_names "$WORKDIR/$p-random.hdr")" == "$(header_names "$WORKDIR/$p-other.hdr")" ]]; then
        pass "HTTP/$v same header set on 200 and 404 answers ($(header_names "$WORKDIR/$p-root.hdr" | paste -sd, -))"
    else
        fail "HTTP/$v header sets differ between answers"
    fi
    # Files as arguments, not a pipe: with pipefail an early grep -q exit
    # could make the pipeline fail and hide a match.
    if grep -qsiE 'alpha|websocket|tungstenite|rustls|hyper|tokio|server:|x-powered' \
        "$WORKDIR/$p-root.hdr" "$WORKDIR/$p-random.hdr" "$WORKDIR/$p-random.body" \
        "$WORKDIR/$p-other.hdr" "$WORKDIR/$p-other.body"; then
        fail "HTTP/$v probe answers reveal the protocol or software"
    else
        pass "HTTP/$v probe answers name no protocol or software"
    fi
}

probe_site 1.1
probe_site 2

tcp_probe="$(in_cli python3 - "$SRV_IP" "$UDP_PORT" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect((host, port))
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    data = s.recv(4096)
    print(f"data:{len(data)}")
except ConnectionRefusedError:
    print("refused")
except socket.timeout:
    print("timeout")
except OSError as e:
    print(f"error:{e.errno}")
PY
)"
case "$tcp_probe" in
    refused | timeout | data:0)
        pass "TCP connect to :$UDP_PORT gets nothing ($tcp_probe)"
        ;;
    *)
        fail "TCP connect to :$UDP_PORT got an answer ($tcp_probe)"
        ;;
esac

if ! kill -0 "$SRV_PID" 2>/dev/null || ! kill -0 "$CLI_PID" 2>/dev/null; then
    fatal "server or client exited during the test"
fi

if ((FAILED)); then
    echo "https-fallback-test.sh FAILED" >&2
    exit 1
fi
echo "https-fallback-test.sh OK"
