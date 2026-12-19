#!/usr/bin/env bash
# End-to-end test of the HTTPS transport (`ROADMAP.md` T-13.5, `SPEC.md` §12):
#   a. the tunnel works over UDP while UDP is open;
#   b. with the server's UDP port dropped by nft, a client started in
#      `transport = "auto"` falls back to HTTPS and the tunnel works again;
#   c. active probes on 443 get an ordinary static site, and a TCP connect to
#      the UDP port gets nothing.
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
    [[ -n "$CLI_PID" ]] && kill -TERM "$CLI_PID" 2>/dev/null || true
    [[ -n "$SRV_PID" ]] && kill -TERM "$SRV_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    ip netns del "$NS_CLI" 2>/dev/null || true
    ip netns del "$NS_SRV" 2>/dev/null || true
    rm -rf "$WORKDIR"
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
    in_cli ss -Htn state established "( dport = :443 )" | grep -c "$SRV_IP:443" || true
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
    local log="$1"
    # Not through `in_cli`: a backgrounded function would leave `$!` naming
    # a subshell instead of the client process.
    RUST_LOG=info ip netns exec "$NS_CLI" "$ALPHA_BIN" up "$WORKDIR/cli.toml" --interface alpha-hc \
        >"$log" 2>&1 &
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

# ---------------------------------------------------------------------------
# Namespaces and veth link.
ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-hsrv type veth peer name veth-hcli
ip link set veth-hsrv netns "$NS_SRV"
ip link set veth-hcli netns "$NS_CLI"

ip -n "$NS_SRV" addr add "$SRV_IP/24" dev veth-hsrv
ip -n "$NS_SRV" link set veth-hsrv up
ip -n "$NS_SRV" link set lo up

ip -n "$NS_CLI" addr add "$CLI_IP/24" dev veth-hcli
ip -n "$NS_CLI" link set veth-hcli up
ip -n "$NS_CLI" link set lo up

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
# Throwaway CA and server certificate for the server's IP address.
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
subjectAltName=IP:$SRV_IP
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

"$ALPHA_BIN" check-config "$WORKDIR/srv.toml" >/dev/null
"$ALPHA_BIN" check-config "$WORKDIR/cli.toml" >/dev/null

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
start_client "$WORKDIR/cli-udp.log"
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

# ---------------------------------------------------------------------------
echo "== b. UDP dropped: the client falls back to HTTPS"
# The drop rule goes first in the chain, so udp_in stops counting.
in_srv nft insert rule inet alpha_e2e input udp dport "$UDP_PORT" counter name udp_dropped drop
if in_cli ping -c 2 -W 1 "$TUN_SRV_IP" >/dev/null 2>&1; then
    fail "ping still answered with the server's UDP port dropped"
else
    pass "UDP tunnel is cut by nft drop"
fi
# A client starting in a network that drops UDP: with no session, two Init
# messages go unanswered and it moves to HTTPS (`SPEC.md` §12.8). A session
# that was already up and carries data notices by the dead peer rule
# (`SPEC.md` §5) in about 20-25 s; this step covers the fresh start.
stop_client
start_client "$WORKDIR/cli-https.log"
if secs="$(wait_for_ping "$FALLBACK_LIMIT_SECS")"; then
    pass "ping through the tunnel again after ${secs}s (limit ${FALLBACK_LIMIT_SECS}s)"
else
    fatal "tunnel did not come up over HTTPS within ${FALLBACK_LIMIT_SECS}s"
fi
tcp_before="$(counter tcp_in)"
udp_before="$(counter udp_in)"
in_cli ping -c 5 -i 0.2 -W 2 "$TUN_SRV_IP" >/dev/null || fail "ping over HTTPS lost packets"
tcp_after="$(counter tcp_in)"
udp_after="$(counter udp_in)"
conns="$(https_conns)"
if ((conns == 1)) && ((tcp_after > tcp_before)) && ((udp_after == udp_before)); then
    pass "tunnel uses HTTPS (1 TCP connection to :443, $((tcp_after - tcp_before)) TCP packets for 5 pings)"
else
    fail "expected HTTPS: conns=$conns tcp_in $tcp_before->$tcp_after udp_in $udp_before->$udp_after"
fi
if grep -q "moving tunnel to HTTPS transport" "$WORKDIR/cli-https.log"; then
    pass "client log reports the move to HTTPS ($(counter udp_dropped) UDP packets dropped)"
else
    fail "client log does not report the move to HTTPS"
fi

# ---------------------------------------------------------------------------
echo "== c. Active probing on 443 and on the UDP port"
probe() {
    # probe NAME PATH [curl args...]: writes NAME.hdr and NAME.body, prints the status.
    local name="$1" path="$2"
    shift 2
    in_cli curl -sS --http1.1 --max-time 10 --cacert "$WORKDIR/ca.pem" \
        -D "$WORKDIR/$name.hdr" -o "$WORKDIR/$name.body" -w '%{http_code}' \
        "$@" "https://$SRV_IP$path"
}

code="$(probe root /)" || code="error"
if [[ "$code" == "200" ]] && grep -qF "$SITE_MARKER" "$WORKDIR/root.body"; then
    pass "GET / returns the decoy site (200)"
else
    fail "GET / returned $code without the decoy page"
fi

RANDOM_PATH="/$(openssl rand -hex 12)"
code="$(probe random "$RANDOM_PATH")" || code="error"
if [[ "$code" == "404" ]]; then
    pass "GET on a random path returns 404"
else
    fail "GET on a random path returned $code"
fi

code="$(probe upgrade "/$(openssl rand -hex 12)" \
    -H "Connection: Upgrade" -H "Upgrade: websocket" \
    -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")" ||
    code="error"
if [[ "$code" == "404" ]]; then
    pass "WebSocket upgrade on a random path returns 404"
else
    fail "WebSocket upgrade on a random path returned $code"
fi

# Header names must be the same for every answer, and nothing may name the
# protocol or the software behind it.
header_names() {
    tail -n +2 "$1" | tr -d '\r' | cut -d: -f1 | tr 'A-Z' 'a-z' | grep -v '^$' | sort
}
if [[ "$(header_names "$WORKDIR/root.hdr")" == "$(header_names "$WORKDIR/random.hdr")" ]] &&
    [[ "$(header_names "$WORKDIR/random.hdr")" == "$(header_names "$WORKDIR/upgrade.hdr")" ]]; then
    pass "same header set on 200 and 404 answers ($(header_names "$WORKDIR/root.hdr" | paste -sd, -))"
else
    fail "header sets differ between answers"
fi
if cat "$WORKDIR"/root.hdr "$WORKDIR"/random.hdr "$WORKDIR"/random.body \
    "$WORKDIR"/upgrade.hdr "$WORKDIR"/upgrade.body |
    grep -qiE 'alpha|websocket|tungstenite|rustls|hyper|tokio|server:|x-powered'; then
    fail "probe answers reveal the protocol or software"
else
    pass "probe answers name no protocol or software"
fi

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
