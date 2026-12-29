#!/usr/bin/env bash
# Send real traffic through the nft policy: a client, an exit with source NAT
# and a remote host, all in private namespaces. Run as root on Linux.
set -euo pipefail
cd "$(dirname "$0")"
exec unshare --net --mount --pid --fork --mount-proc --propagation private --kill-child=KILL \
    bash -euo pipefail -s <<'LAB'
trap 'echo "FAIL: $BASH_COMMAND" >&2' ERR
[[ $$ == 1 && $(ip -o link show | wc -l) == 1 ]]
mount -t tmpfs -o mode=0755,size=8m tmpfs /run
s=8.8.4.5 r=10.88.0.2 far=9.9.9.9 near=192.168.77.9
ip netns add peer
ip netns add world
ip link add pa-up type veth peer name first netns peer
ip link add axfast type veth peer name second netns peer
ip link add eth0 type veth peer name far0 netns world
ip link set lo up
for dev in eth0 pa-up axfast; do ip link set "$dev" up; done
for dev in lo first second; do ip -n peer link set "$dev" up; done
for dev in lo far0; do ip -n world link set "$dev" up; done
# The tunnels are point-to-point, so give every veth end a fixed neighbour.
mac() { python3 -IB -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])'; }
ip addr add "$s/32" dev eth0
# Without any IPv4 address Linux drops every packet from the interface, even
# with a loose reverse path filter.
ip addr add 192.0.2.1/32 dev axfast
ip route add "$r/32" dev pa-up
for dst in "$far" "$near"; do
    ip route add "$dst/32" dev eth0
    ip -n world addr add "$dst/32" dev lo
    ip neigh add "$dst" lladdr "$(ip -n world -j link show far0 | mac)" nud permanent dev eth0
done
ip -n world route add "$s/32" dev far0
# A route to the client's private address, to try packets past the NAT.
ip -n world route add "$r/32" dev far0
for dst in "$s" "$r"; do
    ip -n world neigh add "$dst" lladdr "$(ip -j link show eth0 | mac)" nud permanent dev far0
done
ip neigh add "$r" lladdr "$(ip -n peer -j link show first | mac)" nud permanent dev pa-up
ip neigh add "$r" lladdr "$(ip -n peer -j link show second | mac)" nud permanent dev axfast
ip -n peer addr add "$r/32" dev lo
for dst in "$far" "$near"; do
    ip -n peer route add "$dst/32" dev first src "$r"
    ip -n peer route add "$dst/32" dev second src "$r" table 99
    ip -n peer neigh add "$dst" lladdr "$(ip -j link show pa-up | mac)" nud permanent dev first
    ip -n peer neigh add "$dst" lladdr "$(ip -j link show axfast | mac)" nud permanent dev second
done
# Like the Alpha client, continue a flow on the path that delivered its reply.
ip -n peer rule add fwmark 1 lookup 99
for dev in all first second; do ip netns exec peer sysctl -qw "net.ipv4.conf.$dev.rp_filter=0"; done
ip netns exec peer nft -f - <<'NFT'
table inet lab {
    counter plain { }
    counter fast { }
    chain pre {
        type filter hook prerouting priority -150;
        # Count only the tested IPv4 traffic, excluding background IPv6 packets.
        meta nfproto != ipv4 return
        iifname "first" counter name plain
        iifname "second" counter name fast
        iifname "second" ct mark set 1
    }
    chain out {
        type route hook output priority -150;
        ct mark 1 meta mark set 1
    }
}
NFT
for dev in all eth0 pa-up; do sysctl -qw "net.ipv4.conf.$dev.rp_filter=0"; done
sysctl -qw net.ipv4.ip_forward=1
nft -f - <<NFT
table ip lab {
    chain nat { type nat hook postrouting priority 100; oifname "eth0" ip saddr $r snat to $s; }
}
NFT
bash ./overlay.sh apply "$s" "$r" pa-up axfast eth0
grant() { nft add element inet alpha_transit ready4 "{ $r timeout ${1:-60s} }"; }
revoke() { nft flush set inet alpha_transit ready4; }
cat >/run/world.py <<'PY'
import contextlib, socket, threading

def tcp(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("", port))
    srv.listen()
    def serve(conn):
        with conn, contextlib.suppress(ConnectionError):
            conn.sendall(b"hello")
            while data := conn.recv(4096):
                conn.sendall(data)
    while True:
        threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()

def udp(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, 8, 1)  # IP_PKTINFO: answer from the asked address
    sock.bind(("", port))
    while True:
        data, anc, _, src = sock.recvmsg(4096, 64)
        info = anc[0][2]
        sock.sendmsg([data[:100]], [(socket.IPPROTO_IP, 8, bytes(4) + info[8:12] + bytes(4))], 0, src)

for port in (53, 853, 8080):
    for kind in (tcp, udp):
        threading.Thread(target=kind, args=(port,)).start()
open("/run/world-ready", "w").close()
PY
ip netns exec world python3 -IB /run/world.py &
for _ in {1..50}; do [[ -f /run/world-ready ]] && break; sleep 0.1; done
[[ -f /run/world-ready ]]
cat >/run/client.py <<'PY'
import json, socket, subprocess, sys, time

def paths():
    out = subprocess.run(["nft", "-j", "reset", "counters", "table", "inet", "lab"],
                         check=True, capture_output=True).stdout
    found = {c["counter"]["name"]: c["counter"]["packets"]
             for c in json.loads(out)["nftables"] if "counter" in c}
    return found["plain"], found["fast"]

def expect(what, plain, fast):
    time.sleep(0.1)
    got = paths()
    if (got[0] > 0, got[1] > 0) != (plain, fast):
        raise SystemExit(f"{what}: {got[0]} packets on the main path, {got[1]} on the fast one")

def udp(dst, port, size=20):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        for _ in range(3):
            sock.sendto(bytes(size), (dst, port))
            assert sock.recvfrom(4096)[1] == (dst, port)

def read(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, "closed early"
        data += part
    return data

def opened(dst, port):
    sock = socket.create_connection((dst, port), 2)
    assert read(sock, 5) == b"hello"
    return sock

def echo(sock, size=5000):
    sock.sendall(bytes(size))
    assert read(sock, size) == bytes(size)

far, near, mode = sys.argv[1:4]
paths()
if mode == "main":
    udp(far, 8080)
    with opened(far, 8080) as sock:
        echo(sock)
    expect("no approval", True, False)
elif mode == "fast":
    udp(far, 8080)
    expect("UDP", False, True)
    with opened(far, 8080) as sock:
        # The remote spoke first. An answer to the client's data has to follow.
        expect("TCP before the client's data", True, False)
        echo(sock)
        paths()
        for _ in range(5):
            echo(sock)
        expect("TCP after the client's data", False, True)
        paths()
elif mode == "excluded":
    for port in (53, 853):
        udp(far, port)
        with opened(far, port) as sock:
            echo(sock)
    udp(near, 8080)
    with opened(near, 8080) as sock:
        echo(sock)
    udp(far, 8080, 3000)
    expect("DNS, private address or fragments", True, False)
elif mode == "expiry":
    with opened(far, 8080) as sock, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dgram:
        echo(sock)
        dgram.settimeout(2)
        dgram.sendto(b"1", (far, 8080))
        dgram.recvfrom(100)
        open("/run/switched", "w").close()
        while subprocess.run(["test", "-e", "/run/switched"]).returncode == 0:
            time.sleep(0.05)
        paths()
        # The stream may not move back to the main path. Datagrams may.
        sock.settimeout(1.5)
        sock.sendall(b"late")
        try:
            raise SystemExit(f"TCP still alive: {sock.recv(10)}")
        except TimeoutError:
            pass
        expect("TCP after expiry", False, False)
    with opened(far, 8080) as sock:
        echo(sock)
    udp(far, 8080)
    expect("new flows after expiry", True, False)
PY
client() { ip netns exec peer python3 -IB /run/client.py "$far" "$near" "$1"; }
client main
echo "PASS main path without an approval"
grant
client fast
echo "PASS UDP and TCP replies on the fast path, TCP only after the client's data"
client excluded
echo "PASS DNS ports, private addresses and fragments stay on the main path"
client expiry &
pid=$!
for _ in {1..80}; do [[ -f /run/switched ]] && break; kill -0 "$pid"; sleep 0.05; done
revoke
rm /run/switched
wait "$pid"
echo "PASS expiry closes the fast path and new flows use the main one"
grant
# Count what gets to port 9000 on the remote host, on the exit itself and, over
# the fast path, on the client. The stream cut above may still retransmit.
ip netns exec world nft -f - <<'NFT'
table inet lab {
    counter seen { }
    chain pre { type filter hook prerouting priority -300; meta l4proto { tcp, udp } th dport 9000 counter name seen; }
}
NFT
nft -f - <<'NFT'
table inet lab {
    counter seen { }
    chain local { type filter hook input priority 0; meta l4proto { tcp, udp } th dport 9000 counter name seen; }
}
NFT
ip netns exec peer nft -f - <<'NFT'
table inet lab {
    counter seen { }
    chain early { type filter hook prerouting priority -300; iifname "second" meta l4proto { tcp, udp } th dport 9000 counter name seen; }
}
NFT
cat >/run/send.py <<'PY'
import socket, sys

dev, src, dst, kind = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    sock.bind((src, 0))
    sock.settimeout(0.3)
    try:
        sock.connect((dst, 9000))
        sock.send(b"x")
    except OSError:
        pass
PY
packets() { python3 -IB -c 'import json,sys;print(next(c["counter"]["packets"] for c in json.load(sys.stdin)["nftables"] if "counter" in c))'; }
seen() { ip netns exec "$1" nft -j reset counter inet lab seen | packets; }
seen_here() { nft -j reset counter inet lab seen | packets; }
send() { ip netns exec "$1" python3 -IB /run/send.py "${@:2}"; sleep 0.1; }
for dst in "$far" "$s"; do
    ip -n peer route replace "$dst/32" dev second src "$r" metric 50
    ip -n peer neigh replace "$dst" lladdr "$(ip -j link show axfast | mac)" nud permanent dev second
done
for kind in udp tcp; do
    send peer second "$r" "$far" "$kind"
    send peer second "$r" "$s" "$kind"
done
[[ $(seen world) == 0 && $(seen_here) == 0 ]]
ip -n peer route del "$far/32" dev second src "$r" metric 50
send peer first "$r" "$far" udp
[[ $(seen world) == 1 ]]
for kind in udp tcp; do send world far0 "$far" "$r" "$kind"; done
[[ $(seen peer) == 0 ]]
echo "PASS the fast path starts no flows in either direction"
bash ./overlay.sh remove "$s" "$r" pa-up axfast eth0
LAB
