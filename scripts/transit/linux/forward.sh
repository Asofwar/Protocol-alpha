#!/usr/bin/env bash
# Only for a later iptables FORWARD chain with policy DROP. Append after its
# mandatory filters; review any explicit terminal drop before installing.
set -euo pipefail
[[ $# == 4 && $1 =~ ^(apply|check|remove)$ ]] || exit 2
action=$1 client=$2 fast=$3 wan=$4
[[ $fast =~ ^[A-Za-z0-9_.-]{1,15}$ && $wan =~ ^[A-Za-z0-9_.-]{1,15}$ && $fast != "$wan" ]]
python3 -IB -c 'import ipaddress,sys;ipaddress.IPv4Address(sys.argv[1])' "$client"
if [[ $action != remove ]];then nft list chain inet alpha_transit isolate >/dev/null;fi
rule() {
    local direction=$1
    shift
    local args=(FORWARD "$@" -m conntrack --ctstate ESTABLISHED --ctdir "$direction" -m connmark --mark 0x10000000/0x10000000 -m comment --comment alpha-transit-ready -j ACCEPT)
    if iptables -w 2 -C "${args[@]}" 2>/dev/null;then
        if [[ $action == remove ]];then iptables -w 2 -D "${args[@]}";fi
    elif [[ $action == apply ]];then
        iptables -w 2 -A "${args[@]}"
    elif [[ $action == check ]];then
        return 1
    fi
}
rule ORIGINAL -i "$fast" -o "$wan" -s "$client/32"
rule REPLY -i "$wan" -o "$fast" -d "$client/32"
