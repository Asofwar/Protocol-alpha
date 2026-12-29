#!/usr/bin/env bash
# Run after the interface and packet filter owners signalled readiness.
set -euo pipefail
[[ $# == 5 && $5 =~ ^[0-9]+$ && $5 -ne 0 ]] || exit 2
server=$1 client=$2 primary=$3 fast=$4 uid=$5
nft list set inet alpha_transit ready4 >/dev/null
for chain in input output choose isolate;do nft list chain inet alpha_transit "$chain" >/dev/null;done
[[ $(cat "/proc/sys/net/ipv4/conf/$fast/rp_filter") == 2 ]]
ip -4 rule show pref 11885 | grep -Fq 'lookup 41086'
ip -4 rule show pref 11886 | grep -Fq 'lookup 41086'
ip -4 route get "$client" from "$server" ipproto udp sport 25689 dport 25687 mark 0x10000000 | grep -Fq "dev $fast "
ip -4 route get "$client" | grep -Fq "dev $primary "
exec /usr/bin/setpriv --reuid "$uid" --regid "$uid" --clear-groups --no-new-privs \
    --bounding-set=-all,+net_admin --inh-caps=+net_admin --ambient-caps=+net_admin \
    /usr/bin/python3 -IB "$(dirname "$0")/alpha-ready.py" --server "$server" --client "$client" \
    --primary "$primary" --fast "$fast" --server-port 25689 --client-port 25687 --mark 0x10000000
