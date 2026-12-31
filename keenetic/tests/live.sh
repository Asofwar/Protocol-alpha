#!/bin/sh
# Two remote devices and the actual panel in a disposable network.
set -eu
if [ "$1" != --inside ]; then
    exec unshare -mnpf --mount-proc sh "$0" --inside "$(realpath "$1")"
fi
alpha=$2
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
mount -t sysfs sysfs /sys
ip link set lo up
for n in 1 2; do
    unshare -n sleep 90 &
    peer=$!
    for _ in $(seq 1 100); do
        if [ "$(readlink "/proc/$peer/ns/net")" != "$(readlink /proc/self/ns/net)" ]; then break; fi
        sleep .02
    done
    ip link add "v$n" type veth peer name remote netns "$peer"
    ip addr add "192.0.2.$n/32" dev "v$n"
    ip link set "v$n" up
    ip route add "192.0.2.1$n/32" dev "v$n" src 192.0.2.1
    nsenter -t "$peer" -n ip addr add "192.0.2.1$n/32" dev remote
    nsenter -t "$peer" -n ip link set remote up
    nsenter -t "$peer" -n ip route add 192.0.2.1/32 dev remote
    echo "$peer" >"ns$n"
done
server() { "$alpha" keenetic --root "$d/store" "$@"; }
server server --slot 0 --name Lab --endpoint 192.0.2.1:28465 --address 10.76.0.1/24
server autostart --slot 0 --enabled true
"$alpha" keenetic --root "$d/store" panel >log 2>&1 &
for _ in $(seq 1 100); do
    if [ -f /sys/class/net/opkgtun0/ifindex ]; then break; fi
    sleep .05
done
index=$(cat /sys/class/net/opkgtun0/ifindex)
base=http://127.0.0.1:9473
printf 'Authorization: Bearer %s\n' "$(cat store/admin.key)" >auth
get() { curl -qfsS --noproxy '*' --max-time 10 -H @auth "$base/api/status" >state; }
get
id=$(jq -er '.links[0].id' state)
change() {
    jq -n --arg id "$id" --argjson action "$1" '{slot:0,id:$id,action:$action}' |
        curl -qfsS --noproxy '*' --max-time 15 -H @auth -H 'Content-Type: application/json' \
            -H "Origin: $base" --data-binary @- "$base/api/change" >response
    jq -e '.pending==false' response >/dev/null
    test "$(cat /sys/class/net/opkgtun0/ifindex)" = "$index"
    get
}
remote() { target=$1; shift; nsenter -t "$(cat "ns$target")" -n "$@"; }
issue() {
    change "{\"kind\":\"issue\",\"name\":\"Phone$1\"}"
    jq -jer .profile response | "$alpha" keenetic --root "$d/client$1" import --slot 1 --name Phone
    nsenter -t "$(cat "ns$1")" -n "$alpha" keenetic --root "$d/client$1" start --slot 1 >"log$1" 2>&1 &
    for _ in $(seq 1 100); do
        if remote "$1" ip route add 10.76.0.1/32 dev opkgtun1 2>/dev/null; then return; fi
        sleep .05
    done
    exit 1
}
probe() { remote "$1" ping -nqc 1 -W 2 10.76.0.1 >/dev/null; }
issue 1
probe 1
issue 2
jq -e '.links[0].stats.sessions[0].connected' state >/dev/null
probe 2
first=$(jq -er '.links[0].peers[0].id' state)
change "{\"kind\":\"revoke\",\"peer\":\"$first\"}"
jq -e '.links[0] | .peers[0].name=="Phone2" and (.stats.sessions | length==1 and .[0].connected)' state >/dev/null
probe 2
if probe 1; then exit 1; fi
change '{"kind":"issue","name":"Replacement"}'
jq -e '.links[0] | .peers[1].ip=="10.76.0.2" and .stats.sessions[0].connected and (.stats.sessions[1].connected|not)' state >/dev/null
probe 2
if probe 1; then exit 1; fi
echo 'Live changes kept the other session, removed the old key and preserved peer order'
