#!/usr/bin/env bash
# Run as root on Linux. No addresses or persistent files on the host.
set -euo pipefail
cd "$(dirname "$0")"
exec unshare --net --mount --pid --fork --mount-proc --propagation private --kill-child=KILL \
    bash -euo pipefail -s <<'LAB'
[[ $$ == 1 && $(ip -o link show | wc -l) == 1 ]]
mount -t tmpfs -o mode=0755,size=8m tmpfs /run
for dev in eth0 pa-up axfast; do ip link add "$dev" type dummy; ip link set "$dev" up; done
ip addr add 8.8.4.5/32 dev eth0
ip addr add 10.88.0.1/24 dev pa-up
rp=/proc/sys/net/ipv4/conf/axfast/rp_filter
echo 1 > "$rp"
state=/run/alpha-transit-41086
run() { bash ./overlay.sh "$1" 8.8.4.5 "${2:-10.88.0.2}" pa-up axfast eth0; }
reject() { if run "$@" >/run/error 2>&1;then echo "Unexpected success: $*" >&2;exit 1;fi; }
clean() {
    [[ ! -e $state && $(cat "$rp") == 1 ]]
    [[ -z $(ip -4 rule show table 41086) ]]
    if ip -4 route show table all | grep -q 'table 41086'; then exit 1;fi
    if nft list table inet alpha_transit >/dev/null 2>&1; then exit 1;fi
}
run check; clean
reject apply 127.0.0.1; reject apply 10.88.0.999
if bash ./overlay.sh apply 8.8.4.7 10.88.0.2 pa-up axfast eth0 >/run/error 2>&1;then exit 1;fi
mkdir /run/foreign
ln -s /run/foreign "$state"
reject apply; reject remove
unlink "$state"; clean
nft add table inet alpha_transit
reject apply; nft list table inet alpha_transit >/dev/null; nft delete table inet alpha_transit
ip rule add pref 11886 lookup main
reject apply; ip rule del pref 11886 lookup main
ip rule add pref 100 lookup 41086
reject apply; ip rule del pref 100 lookup 41086
ip route add blackhole default table 41086
reject apply; ip route del blackhole default table 41086; clean
echo "PASS invalid client, foreign nft table, priorities, lookup and routes"
# Simulate a failure after the first rule. Only this private mount tree sees it.
ipbin=$(command -v ip)
cp "$ipbin" /run/real-ip
cat >/run/ip <<'FAIL'
#!/bin/sh
case " $* " in
    *" rule show "*)
        if [ -f /run/readback ]; then rm /run/readback; exit 1;fi ;;
    *" rule add pref 11886 "*)
        if [ -f /run/fail-read ];then touch /run/readback;exec /run/real-ip "$@";fi
        if [ -f /run/failed ]; then /run/real-ip "$@" || exit 1;kill -TERM "$PPID";exit 0;fi
        touch /run/failed;exit 1 ;;
esac
exec /run/real-ip "$@"
FAIL
chmod 755 /run/ip
mount --bind /run/ip "$ipbin"
reject apply; [[ -f /run/failed ]]; clean
reject apply; clean
touch /run/fail-read; reject apply; [[ ! -f /run/readback ]]
umount "$ipbin"; clean
echo "PASS rollback on failure, readback error and TERM during apply"
run apply
[[ $(stat -c %u:%a "$state") == 0:700 && $(cat "$rp") == 2 ]]
nft add element inet alpha_transit ready4 '{ 10.88.0.2 timeout 12s }'
reject apply; reject remove 10.88.0.3
chmod 0644 "$state/state.json"; reject remove; chmod 0600 "$state/state.json"
nft add chain inet alpha_transit foreign
reject remove; nft delete chain inet alpha_transit foreign
ip rule del pref 11885
ip rule add pref 11885 lookup main
reject remove; ip rule del pref 11885 lookup main
ip route replace 10.88.0.2/32 dev eth0 table 41086 metric 100
reject remove
ip route show table 41086 | grep -q 'dev eth0'
ip route del 10.88.0.2/32 dev eth0 table 41086 metric 100
ip route add blackhole 10.88.0.3/32 table 41086
run remove
ip route del blackhole 10.88.0.3/32 table 41086; clean
echo "PASS checked apply, live ready set, changed state, foreign chain, policy and route"
run apply
ip link del axfast
ip link add axfast type dummy
ip link set axfast up
echo 0 > "$rp"
run remove
[[ $(cat "$rp") == 0 ]]
echo 1 > "$rp"; clean
echo "PASS replacement interface kept its rp_filter"
run apply
nft delete table inet alpha_transit
nft add table inet alpha_transit
reject remove
nft list table inet alpha_transit >/dev/null
echo "PASS replacement table protected"
LAB
