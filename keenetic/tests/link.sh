#!/bin/sh
# Root only. Both ends live in a disposable network namespace, never on the host.
set -eu
if [ "${1:-}" != --inside ]; then
    exec unshare -mn sh "$0" --inside "$(realpath "${1:-target/debug/alpha}")"
fi
mount -t sysfs sysfs /sys
alpha=$2
umask 077
d=$(mktemp -d)
cd "$d"
pids=
cleanup() {
    for pid in $pids; do kill "$pid" 2>/dev/null || :; done
    wait
    rm -rf "$d"
}
trap cleanup EXIT
ip link set lo up
ip link add wan0 type dummy
ip link set wan0 up
ip route add default dev wan0 metric 100
ip -6 route add default dev wan0 metric 100
for role in client server; do
    "$alpha" genkey -o "$role.key"
    "$alpha" pubkey <"$role.key" >"$role.pub"
done
cat >server.toml <<EOF
[interface]
private_key_file = "server.key"
listen_port = 27413
address = ["10.71.9.1/24"]
[[peer]]
public_key = "$(cat client.pub)"
allowed_ips = ["10.71.9.2/32"]
EOF
cat >client.toml <<EOF
[interface]
private_key_file = "client.key"
mtu = 1380
address = ["10.71.9.2/24", "fd77:71::2/64"]
[[peer]]
public_key = "$(cat server.pub)"
endpoint = "127.0.0.1:27413"
allowed_ips = ["0.0.0.0/0", "::/0"]
EOF
routes() {
    ip -4 route show
    # IPv6 can publish the TUN's own /128 and a link-local route in main.
    ip -6 route show | sed '/^fe80:.* dev opkgtun0 /d; /^fd77:71::2 dev opkgtun0 /d'
}
ip addr add 10.71.9.100/23 dev wan0
ip -6 addr add fd77:71::100/64 dev wan0 nodad
ip route get 10.71.9.20 >lan
if timeout 3 "$alpha" keenetic run server.toml --slot 1 2>conflict; then exit 1; fi
grep -q 'overlap' conflict
if "$alpha" keenetic ndm server.toml --slot 1 >plan 2>conflict; then exit 1; fi
grep -q 'overlap' conflict
test ! -s plan
ip route get 10.71.9.20 | cmp - lan
ip addr del 10.71.9.100/23 dev wan0
if timeout 3 "$alpha" keenetic run client.toml --slot 0 2>conflict; then exit 1; fi
grep -q 'overlap' conflict
ip -6 addr del fd77:71::100/64 dev wan0
routes >before
"$alpha" keenetic run client.toml --slot 0 >client.log 2>&1 &
pids=$!
ready() {
    for _ in $(seq 1 80); do
        if ip addr show dev "$1" 2>/dev/null | grep -Fq "$2"; then return; fi
        sleep 0.1
    done
    echo "Missing address on $1" >&2
    exit 1
}
ready opkgtun0 10.71.9.2/32
ready opkgtun0 fd77:71::2/128
routes >after
cmp before after
if timeout 4 "$alpha" keenetic run client.toml --slot 0 >collision.log 2>&1; then exit 1; fi
grep -q 'already exists' collision.log
"$alpha" keenetic run server.toml --slot 1 >server.log 2>&1 &
pids="$pids $!"
ready opkgtun1 10.71.9.1/24
for pid in $pids; do kill "$pid"; done
wait
pids=
for ifname in opkgtun0 opkgtun1; do
    if ip link show "$ifname" >/dev/null 2>&1; then exit 1; fi
done
routes >after
cmp before after
"$alpha" keenetic ndm client.toml --slot 0 >commands
grep -Fxq 'interface OpkgTun0 ip address 10.71.9.2 255.255.255.255' commands
grep -Fxq 'interface OpkgTun0 ipv6 address fd77:71::2/128' commands
if grep -Eq 'default|global|configuration|key' commands; then exit 1; fi
"$alpha" keenetic ndm client.toml --slot 0 --policy | grep -Fxq 'ip route default OpkgTun0'
if "$alpha" keenetic ndm server.toml --slot 1 --policy 2>error; then exit 1; fi
if "$alpha" keenetic ndm client.toml --slot 0 --policy --apply 2>error; then exit 1; fi
grep -Fq 'cannot be used with' error
"$alpha" keenetic ndm server.toml --slot 1 | grep -Fxq 'interface OpkgTun1 ip address 10.71.9.1 255.255.255.0'

refuse() {
    if timeout 4 "$alpha" keenetic run client.toml --slot 0 --registered >error 2>&1; then exit 1; fi
    grep -Fq "$1" error
}
refuse 'not found'
ip tuntap add dev opkgtun0 mode tap
refuse 'single-queue TUN'
ip tuntap del dev opkgtun0 mode tap
ip tuntap add dev opkgtun0 mode tun
refuse 'MTU differs'
ip link set dev opkgtun0 mtu 1380 up
ip addr add 10.71.9.2/32 dev opkgtun0
refuse 'addresses differ'
ip addr add fd77:71::2/128 dev opkgtun0 nodad
ip addr add 10.8.8.8/32 dev opkgtun0
refuse 'unexpected address'
ip addr del 10.8.8.8/32 dev opkgtun0
ip -o address show dev opkgtun0 scope global >original
"$alpha" keenetic run client.toml --slot 0 --registered >client.log 2>&1 &
pids=$!
for _ in $(seq 1 80); do
    if grep -qx 1 /sys/class/net/opkgtun0/carrier; then break; fi
    sleep 0.1
done
grep -qx 1 /sys/class/net/opkgtun0/carrier
kill "$pids"
wait "$pids" || :
pids=
ip -o address show dev opkgtun0 scope global >remaining
cmp original remaining
ip tuntap del dev opkgtun0 mode tun
routes >after
cmp before after
echo "Keenetic: both roles, routing, registration and persistent device ownership OK"
