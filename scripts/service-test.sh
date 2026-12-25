#!/usr/bin/env bash
# End-to-end test of a tunnel started by the desktop service on Linux
# (`alpha service run`, `ROADMAP.md` T-20.4f), in network namespaces.
#
# The server runs `alpha up`. The service runs in the client namespace, and
# a small client of the control channel (`docs/desktop-service.md`) asks it
# to bring up a full-tunnel profile with inline keys (`0.0.0.0/0` and
# `::/0`; the client namespace has no IPv6 default route, as on an
# IPv4-only network). Checks: the tunnel starts, ping and 4 MiB of random
# data each way arrive unchanged, the state is `up` over UDP and the
# counters count the data; after the service is killed and started again the
# tunnel comes back by itself; after a move to another network the traffic
# comes back by itself within 10 s; after `down` the interface and its
# routes are gone and the service keeps running; then SIGTERM stops it, and
# the next service starts without a tunnel. The connection journal tells
# all of that and holds no keys. At last the rules by network start and stop
# the tunnel on the wired network.
#
# Uses the default paths of the service (/run/alpha, /var/lib/alpha), so
# it refuses to run where a service is installed. Requires root, iproute2,
# ping and python3. Not part of `cargo test`; CI runs it in
# `.github/workflows/e2e.yml`.
#
#   cargo build --bin alpha
#   sudo scripts/service-test.sh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must be run as root" >&2
    exit 1
fi

ALPHA_BIN="${ALPHA_BIN:-./target/debug/alpha}"
if [[ ! -x "$ALPHA_BIN" ]]; then
    echo "error: $ALPHA_BIN not found (run cargo build --bin alpha)" >&2
    exit 1
fi
SOCKET=/run/alpha/control.sock
if [[ -e "$SOCKET" ]]; then
    echo "error: $SOCKET exists: stop the installed service first" >&2
    exit 1
fi

MIB="${MIB:-4}"
WORKDIR="$(mktemp -d /tmp/alpha-service-XXXXXX)"
NS_SRV="alpha-svc-srv"
NS_CLI="alpha-svc-cli"
SRV_PID=""
SVC_PID=""

cleanup() {
    set +e
    [[ -n "$SVC_PID" ]] && kill -TERM "$SVC_PID" 2>/dev/null
    [[ -n "$SRV_PID" ]] && kill -TERM "$SRV_PID" 2>/dev/null
    wait 2>/dev/null
    ip netns del "$NS_CLI" 2>/dev/null
    ip netns del "$NS_SRV" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

ip netns add "$NS_SRV"
ip netns add "$NS_CLI"
ip link add veth-svc-s type veth peer name veth-svc-c
ip link set veth-svc-s netns "$NS_SRV"
ip link set veth-svc-c netns "$NS_CLI"
ip -n "$NS_SRV" addr add 198.51.100.1/24 dev veth-svc-s
ip -n "$NS_SRV" link set veth-svc-s up
ip -n "$NS_SRV" link set lo up
ip -n "$NS_CLI" addr add 198.51.100.2/24 dev veth-svc-c
ip -n "$NS_CLI" link set veth-svc-c up
ip -n "$NS_CLI" link set lo up
# The server happens to be the gateway too. Its own route is on-link.
ip -n "$NS_CLI" route add default via 198.51.100.1
v4_before="$(ip -n "$NS_CLI" route show)"
ip -n "$NS_CLI" route get 198.51.100.1 | grep '^198.51.100.1 dev veth-svc-c'

umask 077
"$ALPHA_BIN" genkey --output "$WORKDIR/srv.key"
"$ALPHA_BIN" genkey --output "$WORKDIR/cli.key"
"$ALPHA_BIN" genpsk --output "$WORKDIR/shared.psk"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/srv.pqkey"
"$ALPHA_BIN" genpqkey --output "$WORKDIR/cli.pqkey"
SRV_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/srv.key")"
CLI_PUB="$("$ALPHA_BIN" pubkey < "$WORKDIR/cli.key")"
SRV_PQ_PUB="$("$ALPHA_BIN" pqpubkey < "$WORKDIR/srv.pqkey")"
CLI_PQ_PUB="$("$ALPHA_BIN" pqpubkey < "$WORKDIR/cli.pqkey")"

cat > "$WORKDIR/srv.toml" <<EOF
[interface]
private_key_file = "$WORKDIR/srv.key"
pq_private_key_file = "$WORKDIR/srv.pqkey"
listen_port = 51820
address = ["10.77.0.1/24"]

[[peer]]
public_key = "$CLI_PUB"
pq_public_key = "$CLI_PQ_PUB"
psk_file = "$WORKDIR/shared.psk"
allowed_ips = ["10.77.0.2/32"]
EOF

# The profile of the app: the keys inside (docs/android.md).
cat > "$WORKDIR/profile.toml" <<EOF
[interface]
private_key = "$(tr -d '\n' < "$WORKDIR/cli.key")"
pq_private_key = "$(tr -d '\n' < "$WORKDIR/cli.pqkey")"
address = ["10.77.0.2/32"]

[[peer]]
public_key = "$SRV_PUB"
pq_public_key = "$SRV_PQ_PUB"
psk = "$(tr -d '\n' < "$WORKDIR/shared.psk")"
endpoint = "198.51.100.1:51820"
allowed_ips = ["0.0.0.0/0", "::/0"]
EOF

ip netns exec "$NS_SRV" "$ALPHA_BIN" up "$WORKDIR/srv.toml" --interface alpha-ss &
SRV_PID=$!

# One request per call; waits for `want` in the state events when given.
cat > "$WORKDIR/ctl.py" <<'EOF'
import base64, json, socket, sys, time
sock_path, method = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX); s.connect(sock_path); s.settimeout(20)
f = s.makefile("rwb")
def call(i, method, params=None):
    msg = {"id": i, "method": method}
    if params is not None:
        msg["params"] = params
    f.write(json.dumps(msg).encode() + b"\n"); f.flush()
    while True:
        line = json.loads(f.readline())
        if line.get("id") == i:
            if "error" in line:
                sys.exit(f"{method}: {line['error']}")
            return line["result"]
if method == "up":
    profile = base64.b64encode(open(sys.argv[3], "rb").read()).decode()
    call(1, "subscribe")
    call(2, "up", {"name": "e2e", "profile_b64": profile})
    # The handshake starts with the first packet, like WireGuard: here the
    # tunnel only has to be running.
    deadline = time.time() + 15
    while time.time() < deadline:
        line = json.loads(f.readline())
        state = line.get("state", {}).get("state")
        if line.get("event") == "state" and state in ("connecting", "up"):
            print("tunnel running, state", state); break
        if state == "error":
            sys.exit("tunnel error: " + line["state"]["message"])
    else:
        sys.exit("the tunnel did not start")
elif method == "auto_set":
    profile = base64.b64encode(open(sys.argv[3], "rb").read()).decode()
    print(json.dumps(call(1, "auto_set", {
        "enabled": True, "on_wifi": True, "on_ethernet": sys.argv[4] == "wired",
        "trusted_wifi": [], "exact_wifi": [], "use_wildcards": False,
        "stop_on_no_network": False, "wifi_stop_delay_secs": 10,
        "tunnels": [{"id": "1", "name": "e2e", "wifi": [], "profile_b64": profile}],
    })))
else:
    if method != "journal":
        print(json.dumps(call(1, method)))
        sys.exit()
    # A long journal comes in pages.
    page, entries = {"next": 0, "more": True}, {}
    while page["more"]:
        page = call(1, "journal", {"after": page["next"]})
        entries.update((e["seq"], e) for e in page["entries"])
    print(json.dumps({**page, "entries": list(entries.values())}))
EOF

# Returns when the service answers: a killed one leaves its socket behind.
start_service() {
    ip netns exec "$NS_CLI" "$ALPHA_BIN" service run &
    SVC_PID=$!
    for _ in $(seq 50); do
        python3 -I "$WORKDIR/ctl.py" "$SOCKET" status >/dev/null 2>&1 && return
        sleep 0.1
    done
    echo "error: the service does not answer" >&2
    exit 1
}
start_service

echo "Bringing the profile up through the service..."
python3 -I "$WORKDIR/ctl.py" "$SOCKET" up "$WORKDIR/profile.toml"
# The state is already connecting while the runner installs its routes.
# Read one snapshot per poll so grep -q cannot close a pipe on a live dump.
wait_for_routes() {
    local family="$1" last="$2" routes
    for _ in $(seq 50); do
        routes="$(ip -n "$NS_CLI" "-$family" route show)"
        if [[ "$routes" == *"$last dev alpha-gui"* ]]; then
            break
        fi
        sleep 0.1
    done
    echo "$routes"
}
v4="$(wait_for_routes 4 128.0.0.0/1)"
echo "$v4"
for want in "0.0.0.0/1 dev alpha-gui" "128.0.0.0/1 dev alpha-gui" \
    "198.51.100.1 dev veth-svc-c"; do
    if ! grep -q "^$want" <<<"$v4"; then
        echo "error: no route $want" >&2
        exit 1
    fi
done
# Without an IPv6 default route the IPv6 halves still go into the tunnel;
# a kernel without IPv6 gets none.
if ip netns exec "$NS_CLI" test -e /proc/net/if_inet6; then
    v6="$(wait_for_routes 6 8000::/1)"
    echo "$v6"
    for want in "::/1 dev alpha-gui" "8000::/1 dev alpha-gui"; do
        if ! grep -q "^$want" <<<"$v6"; then
            echo "error: no route $want" >&2
            exit 1
        fi
    done
else
    echo "IPv6 is off in this kernel: no IPv6 routes to check"
fi

echo "Ping through the service's tunnel..."
ip netns exec "$NS_CLI" ping -c 3 -W 2 10.77.0.1

cat > "$WORKDIR/xfer.py" <<'EOF'
import hashlib, os, socket, sys
role, host, mib = sys.argv[1], sys.argv[2], int(sys.argv[3])
if role == "recv":
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, 5201)); srv.listen(1); srv.settimeout(30)
    conn, _ = srv.accept(); conn.settimeout(30)
    h = hashlib.sha256(); n = 0
    while True:
        b = conn.recv(1 << 16)
        if not b:
            break
        h.update(b); n += len(b)
    print(h.hexdigest(), n)
else:
    conn = socket.create_connection((host, 5201), timeout=30)
    h = hashlib.sha256(); n = 0
    for _ in range(mib * 16):
        b = os.urandom(1 << 16); h.update(b); n += len(b); conn.sendall(b)
    conn.close()
    print(h.hexdigest(), n)
EOF

transfer() {
    local name="$1" recv_ns="$2" recv_ip="$3" send_ns="$4"
    ip netns exec "$recv_ns" python3 -I "$WORKDIR/xfer.py" recv "$recv_ip" "$MIB" > "$WORKDIR/$name.recv" &
    local recv_pid=$!
    sleep 0.3
    ip netns exec "$send_ns" python3 -I "$WORKDIR/xfer.py" send "$recv_ip" "$MIB" > "$WORKDIR/$name.send"
    wait "$recv_pid"
    if ! cmp -s "$WORKDIR/$name.send" "$WORKDIR/$name.recv"; then
        echo "error: $name data changed in the tunnel" >&2
        exit 1
    fi
    echo "$name: $MIB MiB arrived unchanged"
}
transfer "client->server" "$NS_SRV" 10.77.0.1 "$NS_CLI"
transfer "server->client" "$NS_CLI" 10.77.0.2 "$NS_SRV"

python3 -I - "$WORKDIR/ctl.py" "$SOCKET" "$MIB" <<'EOF'
import json, subprocess, sys
ctl, sock, mib = sys.argv[1], sys.argv[2], int(sys.argv[3])
out = subprocess.run([sys.executable, "-I", ctl, sock, "status"], check=True,
                     capture_output=True, text=True).stdout
status = json.loads(out)
assert status["state"] == {"state": "up", "name": "e2e", "transport": "udp"}, status
stats = status["stats"]
assert stats["rx_bytes"] >= mib << 20 and stats["tx_bytes"] >= mib << 20, stats
assert stats["endpoint"] == "udp://198.51.100.1:51820", stats
print("counters:", stats["rx_bytes"], "bytes in,", stats["tx_bytes"], "bytes out")
EOF

# A crash or a power cut (`ROADMAP.md` T-24.8): nothing is cleaned up, and
# nobody asks the next service for the tunnel.
echo "Killing the service..."
kill -KILL "$SVC_PID"
wait "$SVC_PID" 2>/dev/null || true
for _ in $(seq 50); do
    ip -n "$NS_CLI" link show alpha-gui >/dev/null 2>&1 || break
    sleep 0.1
done
if ip -n "$NS_CLI" link show alpha-gui >/dev/null 2>&1; then
    echo "error: the TUN interface outlived the service" >&2
    exit 1
fi
start_service
started_at=$SECONDS
# The server answers to 10.77.0.1 outside the tunnel too: ask for the state.
until ip netns exec "$NS_CLI" ping -c 1 -W 1 10.77.0.1 >/dev/null &&
    python3 -I "$WORKDIR/ctl.py" "$SOCKET" status | grep '"state": "up"' >/dev/null; do
    if ((SECONDS - started_at > 10)); then
        echo "error: no tunnel 10 s after the service came back" >&2
        python3 -I "$WORKDIR/ctl.py" "$SOCKET" status >&2
        exit 1
    fi
done
echo "the tunnel is back $((SECONDS - started_at)) s after the service"

# Another Wi-Fi (`ROADMAP.md` T-24.4): the link goes down and comes back with
# a new address and a new gateway. The server's own routes answer from the
# address the client knows, as a server behind both networks would.
echo "Moving the client to another network..."
ip -n "$NS_SRV" addr add 192.0.2.1/24 dev veth-svc-s noprefixroute
ip -n "$NS_SRV" route add 192.0.2.0/24 dev veth-svc-s src 198.51.100.1
ip -n "$NS_CLI" link set veth-svc-c down
ip -n "$NS_CLI" addr flush dev veth-svc-c
# Long enough for the journal to call it offline.
sleep 5
ip -n "$NS_CLI" addr add 192.0.2.2/24 dev veth-svc-c
ip -n "$NS_CLI" link set veth-svc-c up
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
v4_moved="$(ip -n "$NS_CLI" route show)"
if ! grep -q "^198.51.100.1 via 192.0.2.1 dev veth-svc-c" <<<"$v4_moved"; then
    echo "error: the route to the server does not use the new gateway:" >&2
    echo "$v4_moved" >&2
    exit 1
fi
v4_before="$(grep -v -e ' dev alpha-gui' -e '^198.51.100.1 ' <<<"$v4_moved")"
# The state and the journal follow once a second.
sleep 1.5

echo "Stopping the tunnel through the service..."
python3 -I "$WORKDIR/ctl.py" "$SOCKET" down
for _ in $(seq 50); do
    ip -n "$NS_CLI" link show alpha-gui >/dev/null 2>&1 || break
    sleep 0.1
done
if ip -n "$NS_CLI" link show alpha-gui >/dev/null 2>&1; then
    echo "error: the TUN interface is still there after down" >&2
    exit 1
fi
if [[ "$(ip -n "$NS_CLI" route show)" != "$v4_before" ]] ||
    grep -q -e '^::/1' -e '^8000::/1' <<<"$(ip -n "$NS_CLI" -6 route show 2>/dev/null)"; then
    echo "error: routes of the tunnel are left after down" >&2
    ip -n "$NS_CLI" route show >&2
    exit 1
fi
python3 -I "$WORKDIR/ctl.py" "$SOCKET" status | grep -q '"state": "down"'
echo "tunnel down, routes removed, service still answers"

kill -TERM "$SVC_PID"
rc=0
wait "$SVC_PID" || rc=$?
SVC_PID=""
if [[ "$rc" -ne 0 ]]; then
    echo "error: the service exited with status $rc after SIGTERM" >&2
    exit 1
fi
if [[ -e "$SOCKET" ]]; then
    echo "error: the service left its socket behind" >&2
    exit 1
fi

# Switched off stays off.
start_service
sleep 1
python3 -I "$WORKDIR/ctl.py" "$SOCKET" status | grep -q '"state": "down"'
if ip -n "$NS_CLI" link show alpha-gui >/dev/null 2>&1; then
    echo "error: a tunnel that was switched off came back" >&2
    exit 1
fi
echo "after down the next service starts without a tunnel"

python3 -I "$WORKDIR/ctl.py" "$SOCKET" journal > "$WORKDIR/journal.json"
python3 -I - "$WORKDIR/journal.json" "$WORKDIR/profile.toml" <<'EOF'
import json, re, sys
text = open(sys.argv[1]).read()
entries = sorted(json.loads(text)["entries"], key=lambda e: e["seq"])
for e in entries:
    print(e["time_ms"], e["level"], f'x{e["count"]}', json.dumps(e["event"]))
# A machine under load may lose an answer or two.
codes = [e["event"]["code"] for e in entries]
codes = [c for c in codes if c not in ("no_answer", "send_failed")]
run = ["start", "connecting", "connected"]
story = ["service_started", *run, "service_started", *run, "offline", "network_changed",
         "connected", "stopped", "service_stopped", "service_started"]
# The journal outlives the service: an earlier run may be there too.
assert codes[-len(story):] == story, codes
starts = [e["event"]["restored"] for e in entries if e["event"]["code"] == "start"]
assert starts[-2:] == [False, True], starts
up = [e for e in entries if e["event"]["code"] == "connected"][-1]
assert up["tunnel"] == "e2e", up
assert up["event"] == {"code": "connected", "transport": "udp",
                       "server": "198.51.100.1:51820"}, up
# The keys of the profile are long base64 strings.
keys = re.findall(r'"([A-Za-z0-9+/]{40,}={0,2})"', open(sys.argv[2]).read())
assert len(keys) >= 5 and not any(key in text for key in keys), "a key in the journal"
print("the journal tells the story, without keys")
EOF

# The rules by network (`ROADMAP.md` T-28.2). There is no Wi-Fi here, so they
# act on the wired network.
wait_for_auto() {
    local want="$1" started=$SECONDS status
    until status="$(python3 -I "$WORKDIR/ctl.py" "$SOCKET" status)" &&
        [[ "$status" == *"\"state\": \"$want\""* ]]; do
        if ((SECONDS - started > 15)); then
            echo "error: the rules did not bring the tunnel to $want: $status" >&2
            python3 -I "$WORKDIR/ctl.py" "$SOCKET" auto_status >&2
            exit 1
        fi
        ip netns exec "$NS_CLI" ping -c 1 -W 1 10.77.0.1 >/dev/null || true
    done
    echo "the rules: tunnel $want after $((SECONDS - started)) s"
}
python3 -I "$WORKDIR/ctl.py" "$SOCKET" auto_set "$WORKDIR/profile.toml" wired
wait_for_auto up
python3 -I "$WORKDIR/ctl.py" "$SOCKET" auto_status | grep -q '"network": "ethernet"'
python3 -I "$WORKDIR/ctl.py" "$SOCKET" auto_set "$WORKDIR/profile.toml" wifi-only
wait_for_auto down
# After a restart the rules are still there, and the user comes first.
python3 -I "$WORKDIR/ctl.py" "$SOCKET" auto_set "$WORKDIR/profile.toml" wired
wait_for_auto up
python3 -I "$WORKDIR/ctl.py" "$SOCKET" down
sleep 5
python3 -I "$WORKDIR/ctl.py" "$SOCKET" status | grep -q '"state": "down"'
kill -TERM "$SVC_PID"
wait "$SVC_PID"
start_service
wait_for_auto up
if [[ "$(stat -c '%a %u' /var/lib/alpha/profiles/auto)" != "600 0" ]]; then
    echo "error: others can read the rules and their keys" >&2
    exit 1
fi
# Nothing is left for another run.
python3 -I "$WORKDIR/ctl.py" "$SOCKET" down
rm /var/lib/alpha/profiles/auto
echo "service-test.sh OK"
