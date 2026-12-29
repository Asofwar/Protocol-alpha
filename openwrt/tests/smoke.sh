#!/bin/sh
# shellcheck shell=dash
# Only run in a disposable VM with both Alpha packages and kmod-tun installed.
set -eu

[ "${ALPHA_DISPOSABLE_VM:-}" = 1 ] || exit 64
[ ! -d /sys/class/net/atest ] && [ ! -d /sys/class/net/asrv ] || exit 65
if uci -q get network.atest >/dev/null || uci -q get network.asrv >/dev/null ||
	uci -q get network.aclient >/dev/null || [ -n "$(uci changes network)" ]; then
	exit 66
fi

wait_for() {
	local limit=40
	until "$@"; do
		limit=$((limit - 1))
		[ "$limit" -gt 0 ] || { echo "timeout: $1"; return 1; }
		sleep 1
	done
}

up() {
	[ "$(ifstatus "$1" | jsonfilter -e '@.up')" = true ]
}

down() {
	[ ! -d "/sys/class/net/$1" ]
}

rpc() {
	ubus -S call luci.alpha "$@"
}

new_key() {
	rpc store '{"kind":"x25519","value":""}' | jsonfilter -e '@.id'
}

public() {
	rpc public "{\"id\":\"$1\"}" | jsonfilter -e '@.public_key'
}

session() {
	[ "$(rpc status '{}' | jsonfilter -e '@.interfaces.atest.peers[0].connected')" = true ]
}

config_error() {
	ifstatus atest | jsonfilter -e '@.errors[*].code' | grep -qx ALPHA_CONFIG
}

ubus call network get_proto_handlers | jsonfilter -e '@.alpha' | grep -q 'no_device\|no-device\|available'
wait_for ubus -S list luci.alpha
server=$(new_key)
s_pub=$(public "$server")
private=$(alpha genkey)
profile="[interface]\nprivate_key = '$private'\naddress = ['10.224.1.2/32']\ndns = ['10.224.8.53']\n[[peer]]\npublic_key = '$s_pub'\nallowed_ips = ['10.224.8.0/24']\nendpoint = '127.0.0.1:51821'"
imported=$(rpc import "{\"profile\":\"$profile\"}")
case "$imported" in *"$private"*) exit 67 ;; esac
client=$(printf '%s\n' "$imported" | jsonfilter -e '@.settings.key_id')
printf '%s\n' "$imported" | jsonfilter -e '@.settings.dns[0]' | grep -Fxq '10.224.8.53'
c_pub=$(public "$client")
[ "$c_pub" = "$(printf '%s\n' "$private" | alpha pubkey)" ]
unset private profile imported
echo 'PROFILE OK'
[ -n "$s_pub" ] && [ -n "$c_pub" ] && [ "$s_pub" != "$c_pub" ] || exit 1
case "$(ls -ld "/etc/alpha/keys/$client")" in
	-rw-------\ *) ;;
	*) exit 1 ;;
esac
rpc import '{"profile":"invalid profile"}' | jsonfilter -e '@.error' | grep -qx INVALID_PROFILE
echo 'KEYS OK'

uci batch <<EOF
set network.asrv=interface
set network.asrv.proto='alpha'
set network.asrv.role='server'
set network.asrv.listen_port='51821'
set network.asrv.key_id='$server'
add_list network.asrv.addresses='10.224.1.1/32'
set network.aclient=alpha_asrv
set network.aclient.public_key='$c_pub'
add_list network.aclient.allowed_ips='10.224.1.2/32'
set network.atest=interface
set network.atest.proto='alpha'
set network.atest.role='client'
set network.atest.key_id='$client'
set network.atest.public_key='$s_pub'
set network.atest.endpoint='127.0.0.1:51821'
set network.atest.udp_source_port='51822'
add_list network.atest.addresses='10.224.1.2/32'
add_list network.atest.addresses='fd77:224::2/128'
add_list network.atest.allowed_ips='10.224.8.0/24'
add_list network.atest.allowed_ips='fd77:225::/64'
add_list network.atest.dns='10.224.8.53'
commit network
EOF
alpha openwrt check asrv
alpha openwrt check atest
ubus call network reload
wait_for up asrv
wait_for up atest
ip addr show dev atest | grep -q '10.224.1.2/32'
ip -6 addr show dev atest | grep -q 'fd77:224::2/128'
ip route show | grep -q '10.224.8.0/24 dev atest'
ip -6 route show | grep -q 'fd77:225::/64 dev atest'
ifstatus atest | jsonfilter -e '@["dns-server"][0]' | grep -q '10.224.8.53'
echo 'NETIFD OK'
ping -c 1 -W 1 10.224.8.1 >/dev/null 2>&1 || :
wait_for session
rpc status '{}' | jsonfilter -e '@.interfaces.asrv.peers[0].endpoint' | grep -Fxq 'udp://127.0.0.1:51822'
echo 'HANDSHAKE OK'
ifdown atest
wait_for down atest
up asrv
if ip route show | grep -q 'dev atest'; then exit 1; fi
ifup atest
wait_for up atest
echo 'RESTART OK'
ifdown atest
wait_for down atest
uci set network.atest.public_key='bad'
uci commit network
if alpha openwrt check atest 2>/dev/null; then exit 1; fi
ubus call network reload
ifup atest
wait_for config_error
down atest
up asrv
echo 'INVALID CONFIG OK'
ifdown asrv
wait_for down asrv
uci delete network.atest
uci delete network.asrv
uci delete network.aclient
uci commit network
ubus call network reload
echo 'CLEANUP OK'
