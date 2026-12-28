#!/usr/bin/env bash
# A Linux-only policy test. All sysctl writes and route changes occur in
# this new network namespace, no control-plane service or external host.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
bin=${ALPHA_ADMIN:-target/debug/alpha-admin}
test -x "$bin" || { echo 'Build alpha-admin first.' >&2; exit 1; }
input=$(mktemp -d /tmp/alpha-policy.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$input"' EXIT
sed -e "s|^conf=.*|conf=$input|" -e "s|^run=.*|run=$input|" deploy/network.sh >"$input/network.sh"
printf 'entry 10.84.0.0/24 fd61:6c70:6861:a54::/80 0 8443\n' >"$input/network"
printf '198.51.100.0/24\n2001:db8::/48\n' | "$bin" prefixes >"$input/direct.nft"
unshare --net -- bash -euo pipefail -s -- "$input" "$(readlink /proc/self/ns/net)" <<'LAB'
test "$(readlink /proc/self/ns/net)" != "$2"
cd "$1"
ip link set lo up
ip link add wan type dummy
ip link set wan up
ip route add default dev wan
ip -6 route add default dev wan
before=$(ip -4 rule show)
forward=$(cat /proc/sys/net/ipv4/ip_forward)
nft add table inet unrelated
for net in 10.84.0.0/25 10.252.0.0/15 fd61:6c70:6861::/48; do
    ip route add "$net" dev wan
    if bash network.sh start >/dev/null 2>&1; then echo "Missed conflict: $net" >&2; exit 1; fi
    ip route del "$net" dev wan
    test "$(ip -4 rule show)" = "$before"
    if nft list table inet pa_console 2>/dev/null; then exit 1; fi
done
bash network.sh start
nft -f - <<'EOF'
add limit inet pa_usage tx1_8 { rate over 1000000 bytes/second burst 125000 bytes; }
add rule inet pa_usage speed iifname "pa-users" limit name ip saddr map { 10.84.0.2 : "tx1_8" } drop
add rule inet pa_usage speed iifname "pa-users" limit name ip6 saddr map { fd61:6c70:6861:a54::2 : "tx1_8" } drop
add quota inet pa_usage q2 { over 1048576 bytes used 320 bytes; }
add rule inet pa_usage budget iifname "pa-users" quota name ip saddr map { 10.84.0.2 : "q2" } drop
add rule inet pa_usage budget oifname "pa-users" quota name ip6 daddr map { fd61:6c70:6861:a54::2 : "q2" } drop
EOF
nft list quota inet pa_usage q2 |grep 'used 320 bytes' >/dev/null
nft -f - <<'EOF'
flush chain inet pa_usage budget
flush chain inet pa_usage speed
delete limit inet pa_usage tx1_8
delete quota inet pa_usage q2
EOF
nft add element inet pa_console allow4 '{ 10.84.0.2 timeout 86400s }'
nft add element inet pa_console allow6 '{ fd61:6c70:6861:a54::2 timeout 3s }'
nft add element inet pa_console main4 '{ 10.84.0.2 }'
nft list chain inet pa_console select_next | grep 'saddr @main4 meta mark set' >/dev/null
nft list chain inet pa_console forward | grep 'ip6 daddr != @allow6 drop' >/dev/null
nft list chain inet pa_console link_filter | grep 'udp dport 8443 drop' >/dev/null
ip link add pa-users type dummy
ip address add 10.84.0.1/24 dev pa-users
ip -6 address add fd61:6c70:6861:a54::1/80 dev pa-users nodad
ip link set pa-users up
for family in -4 -6; do
    ip "$family" rule show | grep 'iif pa-users.*41084' >/dev/null
    ip "$family" route show table 41084 | grep '^unreachable default' >/dev/null
done
ip link add pa-down type dummy
ip link set pa-down up
# If another service purges a fallback route while a link is down,
# bringing that link back must also restore its fail-closed route.
check_guard() {
    local family
    for family in -4 -6; do
        ip "$family" route show table "$1" | grep '^unreachable default .*metric 32767\( \|$\)' >/dev/null || {
            echo "Missing $family fallback route in table $1" >&2
            exit 1
        }
    done
}
for family in -4 -6; do
    ip "$family" route del unreachable default metric 32767 table 41084
done
bash network.sh ready pa-down
check_guard 41084
bash network.sh ready pa-down
check_guard 41084
ip -4 route get 203.0.113.8 from 10.84.0.2 iif pa-users mark 0x20000000 | grep 'dev pa-down' >/dev/null
ip -6 route get 2001:db8:12::8 from fd61:6c70:6861:a54::2 iif pa-users mark 0x20000000 | grep 'dev pa-down' >/dev/null
ip -4 route get 198.51.100.8 from 10.84.0.2 iif pa-users | grep 'dev wan' >/dev/null
ip -4 route get 203.0.113.8 mark 0x20000000 | grep 'dev wan' >/dev/null
ip link del pa-down
if ip route get 203.0.113.8 from 10.84.0.2 iif pa-users mark 0x20000000 2>/dev/null; then exit 1; fi
ip link del pa-users
bash network.sh stop
test "$(ip -4 rule show)" = "$before"
test "$(cat /proc/sys/net/ipv4/ip_forward)" = "$forward"
nft list table inet unrelated >/dev/null
if nft list table inet pa_console 2>/dev/null; then exit 1; fi
if nft list table inet pa_usage 2>/dev/null; then exit 1; fi
printf 'entry 10.84.0.0/24 fd61:6c70:6861:a54::/80 0 0 8443\n' >network
bash network.sh start
nft list chain inet pa_console link_filter | grep 'tcp dport 8443 drop' >/dev/null
if nft list chain inet pa_console link_filter | grep 'udp dport' >/dev/null; then exit 1; fi
bash network.sh stop
# A standby route is never eligible for unrelated local traffic. Each
# table has its own unreachable default, even with both interfaces gone.
mkdir reserve
echo 9443 >reserve/port
ip -6 route add unreachable default metric 300 table 41085
if bash network.sh start >/dev/null 2>&1; then exit 1; fi
ip -6 route del unreachable default metric 300 table 41085
bash network.sh start
nft list chain inet pa_console input | grep 'udp dport 9443 drop' >/dev/null
ip link add pa-users type dummy
ip address add 10.84.0.1/24 dev pa-users
ip -6 address add fd61:6c70:6861:a54::1/80 dev pa-users nodad
ip link set pa-users up
nft list chain inet pa_console input | grep 'iifname "pa-spare".*10.253.9.2.*10.253.9.1.*tcp sport .*41087.*ct state established' >/dev/null
ip link add pa-spare type dummy
ip link set pa-spare up
# Never replace an unrelated route with the same metric.
ip -4 route del unreachable default metric 32767 table 41085
ip -4 route add default dev wan metric 32767 table 41085
if bash network.sh ready pa-spare > /dev/null 2>&1; then exit 1; fi
ip -4 route show table 41085 | grep '^default dev wan .*metric 32767' >/dev/null
ip -4 route del default dev wan metric 32767 table 41085
ip -6 route del unreachable default metric 32767 table 41085
bash network.sh ready pa-spare
check_guard 41085
bash network.sh select reserve
nft list chain inet pa_console route_exit | grep '0x40000000' >/dev/null
if bash network.sh select invalid >/dev/null 2>&1; then exit 1; fi
ip route get 203.0.113.8 from 10.84.0.2 iif pa-users mark 0x40000000 | grep 'dev pa-spare' >/dev/null
ip -6 route get 2001:db8:12::8 from fd61:6c70:6861:a54::2 iif pa-users mark 0x40000000 | grep 'dev pa-spare' >/dev/null
ip route get 203.0.113.8 mark 0x40000000 | grep 'dev wan' >/dev/null
ip link del pa-spare
for mark in 0x20000000 0x40000000; do
    if ip route get 203.0.113.8 from 10.84.0.2 iif pa-users mark "$mark" 2>/dev/null; then exit 1; fi
    if ip -6 route get 2001:db8:12::8 from fd61:6c70:6861:a54::2 iif pa-users mark "$mark" 2>/dev/null; then exit 1; fi
done
bash network.sh select primary
nft list chain inet pa_console route_exit | grep '0x20000000' >/dev/null
ip link del pa-users
bash network.sh stop
test "$(ip -4 rule show)" = "$before"
printf 'exit 10.84.0.0/24 fd61:6c70:6861:a54::/80 2 0 0\n' >network
bash network.sh start
nft list chain inet pa_console input | grep 'iifname "pa-up".*10.253.2.1.*10.253.2.2.*tcp dport .*41087' >/dev/null
# An idle exit must originate data on its own link even if the previous
# node lost its session. No packet may fall back to the WAN.
ip link add pa-up type dummy
ip address add 10.253.2.2/30 dev pa-up
ip link set pa-up up
nft -f - <<'EOF'
add chain inet unrelated check { type filter hook output priority 0; }
add rule inet unrelated check ip daddr 10.253.2.1 oifname "pa-up" icmp type echo-request counter accept
add rule inet unrelated check ip daddr 10.253.2.1 counter drop
EOF
rc=0
CREDENTIALS_DIRECTORY=$PWD timeout 2 bash network.sh echo || rc=$?
test "$rc" = 124
nft list chain inet unrelated check | grep 'echo-request counter packets 1 ' >/dev/null
nft list chain inet unrelated check | grep 'counter packets 0 bytes 0 drop' >/dev/null
ip link del pa-up
bash network.sh stop
echo "IPv4/IPv6 policy, default route, fail-closed link and cleanup OK"
LAB
