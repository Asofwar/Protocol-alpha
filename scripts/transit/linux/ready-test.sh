#!/usr/bin/env bash
# A client and an exit with no upstream interface or default route.
set -euo pipefail
cd "$(dirname "$0")"
exec unshare --net --mount --pid --fork --mount-proc --propagation private --kill-child=KILL \
    bash -euo pipefail -s <<'LAB'
[[ $$ == 1 && $(ip -o link show | wc -l) == 1 ]]
mount -t tmpfs -o mode=0755,size=8m tmpfs /run
install -m 644 alpha-ready.py start.sh /run/
ip netns add peer
ip link add eth0 type dummy
ip link add pa-up type veth peer name first netns peer
ip link add axfast type veth peer name second netns peer
for dev in eth0 pa-up axfast; do ip link set "$dev" up; done
for dev in lo first second; do ip -n peer link set "$dev" up; done
s=8.8.4.5 r=10.88.0.2
ip addr add "$s/32" dev eth0
ip addr add 192.0.2.1/32 dev axfast
ip addr add 192.0.2.2/32 dev pa-up
ip -n peer addr add 192.0.2.3/32 dev second
ip -n peer addr add 192.0.2.4/32 dev first
ip route add "$r/32" dev pa-up
ip -n peer addr add "$r/32" dev lo
ip -n peer route add "$s/32" dev first
ip -n peer route add "$s/32" dev second table 99
ip -n peer rule add oif second lookup 99
ip netns exec peer sysctl -qw net.ipv4.conf.second.rp_filter=2
[[ $(ip netns exec peer sysctl -n net.ipv4.conf.second.rp_filter) == 2 ]]
# Use fixed neighbour entries. The exit normally uses point-to-point TUN devices.
peer_mac=$(ip -n peer -j link show second | python3 -IB -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')
for pair in 'first pa-up' 'second axfast';do
    read -r a b <<<"$pair"
    addr=$(ip -j link show "$b" | python3 -IB -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')
    ip -n peer neigh add "$s" lladdr "$addr" nud permanent dev "$a"
done
ip neigh add "$r" lladdr "$peer_mac" nud permanent dev axfast
rules() { bash overlay.sh "$1" "$s" "$r" pa-up axfast eth0; }
extra() {
    bash control-filter.sh "$1" "$s" "$r" pa-up axfast
    bash forward.sh "$1" "$r" axfast eth0
}
rules apply
for chain in INPUT OUTPUT FORWARD;do iptables -P "$chain" DROP;done
extra apply
extra check
bash /run/start.sh "$s" "$r" pa-up axfast 65534 >/run/service.log 2>&1 &
pid=$!
trap 'cat /run/service.log' ERR
for _ in {1..50};do
    if grep -q 'worker started' /run/service.log;then break;fi
    kill -0 "$pid"
    sleep 0.1
done
grep -q 'worker started without capabilities' /run/service.log
active() { nft get element inet alpha_transit ready4 "{ $r }" >/dev/null 2>&1; }
ip netns exec peer python3 -IB - "$s" "$r" <<'PY' &
import socket, sys, time
from pathlib import Path

def endpoint(name):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name + b"\0")
    sock.bind((sys.argv[2], 25687))
    sock.settimeout(3)
    return sock

server = (sys.argv[1], 25689)
with endpoint(b"first") as plain, endpoint(b"second") as fast:
    plain.sendto(b"\x01", server)
    token, source = fast.recvfrom(33)
    assert source == server and len(token) == 32
    plain.sendto(token, server)
    fast.sendto(bytes([token[0] ^ 1]) + token[1:], server)
    Path("/run/sent").touch()
    for _ in range(100):
        if Path("/run/again").exists():
            break
        time.sleep(0.01)
    else:
        raise SystemExit("negative checks timed out")
    fast.sendto(token, server)
PY
client=$!
for _ in {1..80};do
    if [[ -f /run/sent ]];then break;fi
    kill -0 "$client"
    sleep 0.05
done
[[ -f /run/sent ]]
sleep 0.2
if active;then echo 'early grant' >&2;exit 1;fi
touch /run/again
wait "$client"
for _ in {1..30};do if active;then break;fi;sleep 0.1;done
active
kill "$pid"
wait "$pid" || [[ $? == 143 ]]
sleep 13
if active;then echo 'grant has not expired' >&2;exit 1;fi
extra remove
for chain in INPUT OUTPUT FORWARD;do [[ $(iptables -S "$chain" | wc -l) == 1 ]];done
rules remove
echo 'PASS wrong path, wrong reply, valid reply, expiry, filter removal'
LAB
