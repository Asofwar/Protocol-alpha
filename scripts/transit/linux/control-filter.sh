#!/usr/bin/env bash
# Add only when a later iptables policy would block the service.
set -euo pipefail
[[ $# == 5 && $1 =~ ^(check|apply|remove)$ ]] || exit 2
action=$1 server=$2 client=$3 primary=$4 fast=$5
[[ $primary =~ ^[A-Za-z0-9_.-]{1,15}$ && $fast =~ ^[A-Za-z0-9_.-]{1,15}$ && $primary != "$fast" ]]
python3 -IB -c 'import ipaddress,sys;tuple(map(ipaddress.IPv4Address,sys.argv[1:]))' "$server" "$client"
if [[ $action != remove ]];then
    for chain in input output;do nft list chain inet alpha_transit "$chain" >/dev/null;done
fi
rule() {
    local args=("$@" -m comment --comment alpha-control-ready -j ACCEPT)
    if iptables -w 2 -C "${args[@]}" 2>/dev/null;then
        if [[ $action == remove ]];then iptables -w 2 -D "${args[@]}";fi
    elif [[ $action == apply ]];then
        iptables -w 2 -A "${args[@]}"
    elif [[ $action == check ]];then
        return 1
    fi
}
for dev in "$primary" "$fast";do
    rule INPUT -i "$dev" -s "$client/32" -d "$server/32" -p udp --sport 25687 --dport 25689
done
rule OUTPUT -o "$fast" -s "$server/32" -d "$client/32" -p udp --sport 25689 --dport 25687 -m mark --mark 0x10000000/0x10000000
