#!/bin/sh
set -eu
if [ "$1" != --inside ]; then
    exec unshare -mn sh "$0" --inside "$(realpath "$1")"
fi
alpha=$2
umask 077
d=$(mktemp -d)
cd "$d"
service=
cleanup() {
    if [ -n "$service" ]; then kill "$service" 2>/dev/null || :; wait; fi
    rm -rf "$d"
}
trap cleanup EXIT
ip link set lo up
mount -t sysfs sysfs /sys
manage() { "$alpha" keenetic --root "$d/store" "$@"; }
for n in 1 2 3; do
    manage server --slot "$n" --name "server $n" --address "10.74.$n.1/24" --endpoint "192.0.2.1:2714$n"
done
for n in 1 2; do manage autostart --slot "$n" --enabled true; done
ready() {
    for _ in $(seq 1 "$2"); do
        if ip addr show "opkgtun$1" 2>/dev/null | grep -Fq "10.74.$1.1/24"; then return; fi
        sleep 0.1
    done
    echo "TUN $1 missing" >&2
    exit 1
}
start() {
    "$alpha" keenetic --root "$d/store" service >service.log 2>&1 &
    service=$!
    ready 2 100
}
absent() {
    for _ in $(seq 1 70); do
        if ! ip link show "opkgtun$1" >/dev/null 2>&1; then return; fi
        sleep 0.1
    done
    echo "Stale TUN $1" >&2
    exit 1
}
start
ready 1 100
absent 3
if manage autostart --slot 3 --enabled true 2>err; then exit 1; fi
grep -q 'busy' err
if [ "${RECOVERY:-0}" = 1 ]; then
    child=
    tr ' ' '\n' <"/proc/$service/task/$service/children" >child-ids
    while IFS= read -r pid; do
        if tr '\0' ' ' <"/proc/$pid/cmdline" | grep -Fq 'start --monitor --slot 1 '; then child=$pid; fi
    done <child-ids
    test -n "$child"
    kill -KILL "$child"
    absent 1
    ready 2 5
    ready 1 400
    grep -q interrupted service.log
fi
kill "$service"
wait "$service"
service=
absent 1
absent 2
ip link add opkgtun1 type dummy
ip addr add 198.51.100.1/24 dev opkgtun1
start
ip addr show opkgtun1 | grep -Fq 198.51.100.1
grep -q occupied service.log
kill -KILL "$service"
wait "$service" 2>/dev/null || :
service=
absent 2
ip addr show opkgtun1 | grep -Fq 198.51.100.1
echo "Keenetic: autostart, store lock, isolated failure, graceful and abrupt exit OK"
