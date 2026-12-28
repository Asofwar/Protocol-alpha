#!/usr/bin/env bash
# Run only by the managed units. Never flush an existing ruleset, change the
# default route or send locally originated (including SSH) packets down a link.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
conf=/etc/alpha-console
run=/run/alpha-network
table=41084
pref=11884
mark=0x20000000
if [[ $1 == echo ]]; then conf=$CREDENTIALS_DIRECTORY; fi
read -r role pool subnet6 previous blocked_udp blocked_tcp <"$conf/network"
case "$role" in
    server|entry) incoming=pa-users ;;
    relay|exit) incoming=pa-up ;;
    *) exit 1 ;;
esac
chain=false
if [[ $role == entry || $role == relay ]]; then chain=true; fi
fail() { echo "$*" >&2; exit 1; }

spare=false
spare_mark=0x40000000
spare_pref=11885
spare_table=41085
choice=primary
if [[ $role == entry && -s $conf/reserve/port ]]; then
    spare=true
    read -r spare_port <"$conf/reserve/port"
    [[ $spare_port =~ ^[1-9][0-9]{0,4}$ && $spare_port -lt 65536 ]] || fail 'Проверьте резервный порт.'
    if [[ -f $conf/exit && $(<"$conf/exit") == reserve ]]; then choice=reserve; fi
fi
selector() {
    if [[ $1 == reserve ]]; then
        echo "meta mark set meta mark | $spare_mark"
    else
        echo "meta mark set meta mark | $mark"
    fi
}

wan() {
    ip "-$1" route show default | awk 'NR==1 {for (i=1;i<NF;i++) if ($i=="dev") print $(i+1)}'
}

# Generate the whole nftables transaction before activating any policy.
rules() {
    local wan4 wan6
    wan4=$(wan 4)
    wan6=$(wan 6)
    [[ $wan4 =~ ^[[:alnum:]_.-]+$ ]] || fail "Не найден внешний интерфейс IPv4."
    [[ -z $wan6 || $wan6 =~ ^[[:alnum:]_.-]+$ ]] || fail "Не удалось определить внешний интерфейс IPv6."
    cat <<NFT
table inet pa_console {
    $(cat "$conf/direct.nft")
    set allow4 { type ipv4_addr; flags timeout; }
    set allow6 { type ipv6_addr; flags timeout; }
    set main4 { type ipv4_addr; }
    set main6 { type ipv6_addr; }
    set spare4 { type ipv4_addr; }
    set spare6 { type ipv6_addr; }
    set local4 { type ipv4_addr; }
    set local6 { type ipv6_addr; }
    chain link_filter {
NFT
    if ((blocked_udp)); then echo "        udp dport $blocked_udp drop"; fi
    if ((blocked_tcp)); then echo "        tcp dport $blocked_tcp drop"; fi
    cat <<NFT
    }
    chain input {
        type filter hook input priority -5; policy accept;
        jump link_filter
NFT
    if $spare; then
        echo "        udp dport $spare_port drop"
        echo '        iifname "pa-spare" ip saddr 10.253.9.2 ip daddr 10.253.9.1 icmp type { echo-request, echo-reply } accept'
        echo '        iifname "pa-spare" ip saddr 10.253.9.2 ip daddr 10.253.9.1 tcp sport { 41085, 41087 } ct state established accept'
    fi
    if ((previous)); then
        echo "        iifname \"pa-up\" ip saddr 10.253.$previous.1 ip daddr 10.253.$previous.2 icmp type { echo-request, echo-reply } accept"
        echo "        iifname \"pa-up\" ip saddr 10.253.$previous.1 ip daddr 10.253.$previous.2 tcp dport { 41085, 41087 } accept"
        if [[ -f $conf/delegated ]]; then
            echo "        iifname \"pa-up\" ip saddr 10.253.$previous.1 ip daddr 10.253.$previous.2 tcp dport 41086 accept"
        fi
    fi
    if $chain; then
        local next=$((previous + 1))
        echo "        iifname \"pa-down\" ip saddr 10.253.$next.2 ip daddr 10.253.$next.1 icmp type { echo-request, echo-reply } accept"
        echo "        iifname \"pa-down\" ip saddr 10.253.$next.2 ip daddr 10.253.$next.1 tcp sport { 41085, 41086, 41087 } ct state established accept"
    fi
    cat <<NFT
        iifname { "pa-users", "pa-up", "pa-down", "pa-spare" } drop
    }
NFT
    if $chain; then
        cat <<NFT
    chain route_exit {
        $(selector "$choice")
    }
    chain select_next {
        type filter hook prerouting priority -145; policy accept;
        iifname "$incoming" meta mark set meta mark & 0x9fffffff
        iifname "$incoming" ip daddr @direct4 return
        iifname "$incoming" ip6 daddr @direct6 return
        iifname "pa-users" ip saddr @local4 return
        iifname "pa-users" ip6 saddr @local6 return
        iifname "pa-users" ip saddr @main4 meta mark set meta mark | $mark return
        iifname "pa-users" ip6 saddr @main6 meta mark set meta mark | $mark return
        iifname "pa-users" ip saddr @spare4 meta mark set meta mark | $spare_mark return
        iifname "pa-users" ip6 saddr @spare6 meta mark set meta mark | $spare_mark return
        iifname "$incoming" jump route_exit
    }
NFT
    fi
    cat <<NFT
    chain forward {
        type filter hook forward priority -5; policy accept;
        iifname "pa-users" ip saddr != @allow4 drop
        iifname "pa-users" ip6 saddr != @allow6 drop
        oifname "pa-users" ip daddr != @allow4 drop
        oifname "pa-users" ip6 daddr != @allow6 drop
        iifname "$incoming" ip saddr != $pool drop
        iifname "$incoming" ip6 saddr != $subnet6 drop
        iifname "$incoming" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } drop
        iifname "$incoming" ip6 daddr != 2000::/3 drop
NFT
    if $chain; then
        if $spare; then
            echo '        iifname "pa-users" oifname "pa-spare" accept'
            echo '        iifname "pa-spare" oifname "pa-users" ct state established,related accept'
        fi
        cat <<NFT
        iifname "$incoming" oifname "pa-down" accept
        iifname "pa-users" oifname "$wan4" ip saddr @local4 accept
        iifname "$incoming" oifname "$wan4" ip daddr @direct4 accept
        iifname "pa-down" oifname "$incoming" ct state established,related accept
NFT
        if [[ -n $wan6 ]]; then
            echo "        iifname \"pa-users\" oifname \"$wan6\" ip6 saddr @local6 accept"
            echo "        iifname \"$incoming\" oifname \"$wan6\" ip6 daddr @direct6 accept"
        fi
    else
        echo "        iifname \"$incoming\" oifname \"$wan4\" ip saddr $pool accept"
        if [[ -n $wan6 ]]; then
            echo "        iifname \"$incoming\" oifname \"$wan6\" ip6 saddr $subnet6 accept"
        fi
    fi
    cat <<NFT
        iifname { "pa-up", "pa-users", "pa-down", "pa-spare" } drop
        oifname "$incoming" ct state established,related accept
        oifname { "pa-up", "pa-users", "pa-down", "pa-spare" } drop
    }
    chain nat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "$incoming" oifname "$wan4" ip saddr $pool masquerade
NFT
    if [[ -n $wan6 ]]; then
        echo "        iifname \"$incoming\" oifname \"$wan6\" ip6 saddr $subnet6 masquerade"
    fi
    echo '    }'
    echo '}'
    if [[ $incoming == pa-users ]]; then
        cat <<'NFT'
table inet pa_usage {
    set tx4 { type ipv4_addr; flags dynamic; size 256; counter; }
    set rx4 { type ipv4_addr; flags dynamic; size 256; counter; }
    set tx6 { type ipv6_addr; flags dynamic; size 256; counter; }
    set rx6 { type ipv6_addr; flags dynamic; size 256; counter; }
    chain speed {
        type filter hook forward priority -4; policy accept;
    }
    chain budget {
        type filter hook forward priority -3; policy accept;
    }
    chain sent {
        type filter hook forward priority 10; policy accept;
        iifname "pa-users" update @tx4 { ip saddr counter }
        iifname "pa-users" update @tx6 { ip6 saddr counter }
    }
    chain received {
        type filter hook forward priority 10; policy accept;
        oifname "pa-users" update @rx4 { ip daddr counter }
        oifname "pa-users" update @rx6 { ip6 daddr counter }
    }
}
NFT
    fi
}

preflight() {
    local family device
    for device in pa-users pa-up pa-down pa-spare; do
        if ip link show dev "$device" &>/dev/null; then fail "Интерфейс $device уже существует."; fi
    done
    for device in pa_console pa_usage; do
        if nft list table inet "$device" &>/dev/null; then fail "Таблица $device уже существует."; fi
    done
    if [[ -n $(ip -4 route show table main match "$pool" | awk '$1!="default"') ||
        -n $(ip -4 route show table main root "$pool") ||
        -n $(ip -6 route show table main match "$subnet6" | awk '$1!="default"') ||
        -n $(ip -6 route show table main root "$subnet6") ]]; then fail "Подсеть клиентов уже занята."; fi
    if ((previous)) || $chain; then
        if [[ -n $(ip -4 route show table main match 10.253.0.0/16 | awk '$1!="default"') ||
            -n $(ip -4 route show table main root 10.253.0.0/16) ]]; then
            fail "Занята транзитная сеть 10.253.0.0/16."
        fi
    fi
    if $chain; then
        for family in -4 -6; do
            if $spare && { [[ -n $(ip "$family" route show table "$spare_table" 2>/dev/null || :) ]] ||
                ip "$family" rule show | grep -E "^$spare_pref:|lookup $spare_table([[:space:]]|$)" >/dev/null; }; then
                fail "Занята таблица $spare_table или правило $spare_pref."
            fi
            if [[ -n $(ip "$family" route show table "$table" 2>/dev/null || :) ]] ||
                ip "$family" rule show | grep -E "^$pref:|lookup $table([[:space:]]|$)" >/dev/null; then
                fail "Занята таблица $table или правило $pref."
            fi
        done
    fi
    rules >"$run/rules.nft"
    nft --check --file "$run/rules.nft"
}

set_forward() {
    local path=$1 value=$2 old
    read -r old <"$path"
    if [[ $old != "$value" ]]; then
        printf '%s %s %s\n' "$path" "$old" "$value" >>"$run/restore"
        echo "$value" >"$path"
    fi
}

stop() {
    local family path old value
    for family in -4 -6; do
        if [[ -e $run/spare$family ]]; then
            ip "$family" rule del pref "$spare_pref" iif "$incoming" fwmark "$spare_mark/$spare_mark" table "$spare_table" 2>/dev/null || :
            ip "$family" route del unreachable default metric 32767 table "$spare_table" 2>/dev/null || :
            rm -f "$run/spare$family"
        fi
        if [[ -e $run/rule$family ]]; then
            ip "$family" rule del pref "$pref" iif "$incoming" fwmark "$mark/$mark" table "$table" 2>/dev/null || :
            ip "$family" route del unreachable default metric 32767 table "$table" 2>/dev/null || :
        fi
    done
    if [[ -f $run/restore ]]; then
        while read -r path old value; do
            if [[ -f $path && $(<"$path") == "$value" ]]; then echo "$old" >"$path"; fi
        done < <(tac "$run/restore")
    fi
    if [[ -e $run/installed ]]; then
        nft delete table inet pa_console 2>/dev/null || :
        if [[ $incoming == pa-users ]]; then nft delete table inet pa_usage 2>/dev/null || :; fi
    fi
    rm -f "$run/installed" "$run/rule-4" "$run/rule-6" "$run/restore" "$run/rules.nft"
}

start() {
    local family v6dev
    preflight
    trap stop EXIT
    nft --file "$run/rules.nft"
    touch "$run/installed"
    if $chain; then
        for family in -4 -6; do
            if $spare; then
                ip "$family" route add unreachable default metric 32767 table "$spare_table"
                touch "$run/spare$family"
                ip "$family" rule add pref "$spare_pref" iif "$incoming" fwmark "$spare_mark/$spare_mark" table "$spare_table"
            fi
            ip "$family" route add unreachable default metric 32767 table "$table"
            touch "$run/rule$family"
            ip "$family" rule add pref "$pref" iif "$incoming" fwmark "$mark/$mark" table "$table"
        done
    fi
    if $spare; then echo "$choice" >"$run/exit"; fi
    set_forward /proc/sys/net/ipv4/ip_forward 1
    v6dev=$(wan 6)
    if [[ -n $v6dev && $(<"/proc/sys/net/ipv6/conf/$v6dev/accept_ra") == 1 ]]; then
        set_forward "/proc/sys/net/ipv6/conf/$v6dev/accept_ra" 2
    fi
    if [[ -n $v6dev ]] || $chain; then set_forward /proc/sys/net/ipv6/conf/all/forwarding 1; fi
    trap - EXIT
}

ready() {
    local dev=$1 family owner=rule
    case "$dev" in pa-up|pa-down|pa-users|pa-spare) ;; *) exit 1 ;; esac
    for _ in {1..100}; do
        if ip -o link show up dev "$dev" 2>/dev/null | grep -q .; then break; fi
        sleep 0.1
    done
    ip -o link show up dev "$dev" | grep -q . || fail "Интерфейс $dev не запустился."
    if [[ $dev == pa-down || $dev == pa-spare ]]; then
        if [[ $dev == pa-spare ]]; then
            $spare || exit 1
            table=$spare_table
            owner=spare
        fi
        # A link can restart without alpha-network.service. Restore a missing
        # fallback in our own table before making either family usable.
        for family in -4 -6; do
            [[ -e "$run/$owner$family" ]] || fail "Таблица $table не подготовлена для $dev."
            if ! ip "$family" route show table "$table" 2>/dev/null |
                grep -E '^unreachable default .*metric 32767([[:space:]]|$)' >/dev/null; then
                # Never replace an unrelated route at the same metric.
                ip "$family" route add unreachable default metric 32767 table "$table"
            fi
        done
        echo 2 >"/proc/sys/net/ipv4/conf/$dev/rp_filter"
        ip -4 route replace default dev "$dev" metric 100 table "$table"
        ip -6 route replace default dev "$dev" metric 100 table "$table"
    elif [[ $dev == pa-users ]]; then
        for _ in {1..50}; do
            if [[ -S $run/clients.sock ]]; then return; fi
            sleep 0.1
        done
        fail "Служба управления клиентами не запустилась."
    elif [[ $dev == pa-up ]]; then
        # Trigger a handshake even before the first forwarded packet.
        ping -c 1 -W 1 -I "$dev" "10.253.$previous.1" >/dev/null || :
    fi
}

# Pick the same pair in both instances. Never widen a unit's own CPU mask.
relay_affinity() {
    local tree=/sys/fs/cgroup path group quota period allowed required=1 common=''
    local range cpu topology package core first='' first_cpu=''
    local -a ranges
    command -v taskset >/dev/null || return 1
    grep -qw cpu "$tree/cgroup.controllers" || return 1
    IFS= read -r group </proc/self/cgroup || return 1
    [[ $group == 0::/* && $group != *..* ]] || return 1
    path=$tree${group#0::}
    while [[ $path != "$tree" ]]; do
        [[ -d $path ]] || return 1
        if [[ -e $path/cpu.max ]]; then
            read -r quota period <"$path/cpu.max" || return 1
            [[ $period =~ ^[1-9][0-9]*$ ]] || return 1
            [[ $quota == max || ( $quota =~ ^[0-9]+$ && $quota -ge $((required * period)) ) ]] || return 1
        fi
        # Both services share the parent slice's quota and CPU set.
        required=2
        path=${path%/*}
        if [[ -z $common && -r $path/cpuset.cpus.effective ]]; then
            read -r common <"$path/cpuset.cpus.effective" || return 1
        fi
    done
    allowed=$(awk '$1 == "Cpus_allowed_list:" {print $2}' /proc/self/status) || return 1
    [[ -n $allowed && $allowed == "$common" ]] || return 1
    IFS=, read -ra ranges <<<"$allowed"
    for range in "${ranges[@]}"; do
        [[ $range =~ ^[0-9]+(-[0-9]+)?$ ]] || return 1
        for ((cpu=${range%-*};cpu<=${range##*-};cpu++)); do
            topology=/sys/devices/system/cpu/cpu$cpu/topology
            read -r package <"$topology/physical_package_id" || return 1
            read -r core <"$topology/core_id" || return 1
            [[ $package =~ ^[0-9]+$ && $core =~ ^[0-9]+$ ]] || return 1
            if [[ -z $first ]]; then
                first=$package:$core
                first_cpu=$cpu
            elif [[ $first != "$package:$core" ]]; then
                if [[ $1 == "$incoming" ]]; then cpu=$first_cpu; fi
                taskset -pc "$cpu" "$$" >/dev/null
                return
            fi
        done
    done
    return 1
}

case "$1" in
    echo)
        $chain || ((previous)) || exit 1
        # The only task with raw socket access. No HTTP, DNS or report parsing.
        export LC_ALL=C
        umask 022
        failed=0
        samples=0
        last_rx=
        while true; do
            # A responder that just restarted cannot initiate a handshake.
            # Real traffic from the initiator arms the normal dead-peer timer.
            if ((previous)); then
                rx=
                read -r rx 2>/dev/null </sys/class/net/pa-up/statistics/rx_packets || :
                if [[ -z $last_rx || $last_rx == "$rx" ]]; then
                    ping -4 -n -q -c 1 -W 1 -I pa-up "10.253.$previous.1" >/dev/null 2>&1 || :
                fi
                last_rx=$rx
                if ! $chain; then sleep 4; continue; fi
            fi
            code=0
            reply=$(ping -4 -n -c 1 -W 1 -I pa-down "10.253.$((previous+1)).2" 2>/dev/null) || code=$?
            if ((code<2)); then
                failed=$(((failed*2+code)&1023))
                if ((samples<10)); then samples=$((samples+1)); fi
                rtt=-
                if [[ $code == 0 && $reply =~ time=([0-9.]+) ]]; then rtt=${BASH_REMATCH[1]}; fi
                printf '%s %s %s %s\n' "$(date +%s)" "$failed" "$samples" "$rtt" >/run/alpha-echo/next
                mv /run/alpha-echo/next /run/alpha-echo/sample
            fi
            sleep 4
        done
        ;;
    select)
        $spare || fail 'Резервный выход не настроен.'
        case "${2:-}" in primary|reserve) ;; *) exit 1 ;; esac
        exec 8>"$run/select.lock"
        flock 8
        nft -f - <<NFT
flush chain inet pa_console route_exit
add rule inet pa_console route_exit $(selector "$2")
NFT
        echo "$2" >"$run/exit.next"
        mv -f "$run/exit.next" "$run/exit"
        ;;
    start) start ;;
    stop) stop ;;
    run)
        flag=$conf/relay-affinity
        if $chain && [[ ( $2 == "$incoming" || $2 == pa-down ) && -f $flag && ! -L $flag && ! -s $flag ]]; then
            relay_affinity "$2" || echo "Keeping inherited CPU affinity for $2." >&2
        fi
        case "$2" in
            pa-users) exec /usr/local/lib/alpha-console/alpha managed-clients ;;
            pa-spare) exec /usr/local/lib/alpha-console/alpha up "$conf/reserve/pa-down.toml" --interface pa-spare ;;
            pa-up|pa-down)
                profile="$conf/$2.toml"
                if [[ $2 == pa-up && -s $run/pa-up.toml ]]; then profile="$run/pa-up.toml"; fi
                exec /usr/local/lib/alpha-console/alpha up "$profile" --interface "$2"
                ;;
            *) exit 1 ;;
        esac
        ;;
    prepare)
        case "$2" in
            pa-users) /usr/local/lib/alpha-console/alpha-admin render ;;
            pa-spare) $spare && test -s "$conf/reserve/pa-down.toml" ;;
            pa-up|pa-down) test -s "$conf/$2.toml" ;;
            *) exit 1 ;;
        esac
        ;;
    ready) ready "$2" ;;
    *) exit 1 ;;
esac
