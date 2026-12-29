#!/bin/sh
# shellcheck shell=dash disable=SC1091
# Run on OpenWrt with its real jshn. No root, UCI writes or network required.
set -e
. /usr/share/libubox/jshn.sh
. "${0%/*}/alpha-transit"
[ "$PROBE_BIN" = /usr/lib/alpha-transit/alpha-probe ]
PROBE_BIN=/bin/sh

ubus() {
	case "$*" in
		'-S call uci get {"config":"alpha_transit","section":"main"}') [ -n "$fixture" ] && printf '%s\n' "$fixture" ;;
		'-S call network.interface.alpha0 status') [ -n "$status" ] && printf '%s\n' "$status" ;;
		*) return 1 ;;
	esac
}

procd_open_instance() { [ "$1" = main ] && [ "$instance" = 0 ]; }
procd_set_param() {
	case "$1" in
		command) shift; [ "$#" -eq 13 ]; command_line="$*" ;;
		netdev) bound="$2" ;;
		respawn) [ "$*" = 'respawn 60 5 3' ] ;;
	esac
}
procd_close_instance() { instance=1; }
procd_add_reload_trigger() { config="$1"; }
procd_add_reload_interface_trigger() { trigger="$1"; }

check() {
	instance=0 command_line='' bound='' trigger='' config=''
	start_service
	service_triggers
	[ "$config" = alpha_transit ]
	[ "$trigger" = "$1" ]
	[ "$instance" = "$2" ]
	if [ "$instance" = 1 ]; then
		[ "$bound" = alpha0 ]
		[ "$command_line" = '/bin/sh --server 192.0.2.1 --client 10.77.98.2 --device alpha0 --server-port 25689 --client-port 25687 --interval 4' ]
	fi
}

profile() {
	fixture=$(printf '{"values":{".name":"main",".type":"%s",".anonymous":false,".index":0,"enabled":"%s","interface":"%s","client":"%s","server":%s%s}}' \
		"$1" "$2" "$3" "$4" "$5" "${6-}")
}

link() {
	status=$(printf '{"up":%s,"proto":"%s","l3_device":"%s","data":{"server":%s,"peers":%s},"ipv4-address":[{"address":"%s"}%s]}' \
		"$1" "$2" "$3" "$4" "$5" "$6" "${7-}")
}

client_ip=10.77.98.2
server_ip='"192.0.2.1"'
profile probe 1 alpha0 "$client_ip" "$server_ip"
link true alpha alpha0 false 2 "$client_ip"
check alpha0 1

# A waiting service must keep the interface trigger and remove its instance.
status=''
check alpha0 0
link false alpha alpha0 false 2 "$client_ip"
check alpha0 0
link true dhcp alpha0 false 2 "$client_ip"
check alpha0 0
link true alpha wan false 2 "$client_ip"
check alpha0 0
link true alpha alpha0 true 2 "$client_ip"
check alpha0 0
link true alpha alpha0 false 1 "$client_ip"
check alpha0 0
link true alpha alpha0 false 2 10.77.98.20
check alpha0 0
link true alpha alpha0 false 2 "$client_ip" ',{"address":"10.77.98.3"}'
check alpha0 0
link true alpha alpha0 false 2 "$client_ip"
check alpha0 1

fixture=''
check '' 0
fixture='{"values":{".name":"main",".type":"probe"}}'
check '' 0
profile probe 0 alpha0 "$client_ip" "$server_ip"
check '' 0
profile other 1 alpha0 "$client_ip" "$server_ip"
check '' 0
profile probe 1 alpha0 "$client_ip" "[$server_ip]"
check '' 0
profile probe 1 alpha0 "$client_ip" '"10.77.98.2"'
check '' 0
profile probe 1 alpha0 "$client_ip" "$server_ip" ',"extra":true'
check '' 0
for name in '' '-x' 'alpha0 *' 'a.b' 'alpha0;exit' '0123456789abcdef'; do
	profile probe 1 "$name" "$client_ip" "$server_ip"
	check '' 0
done
for invalid in 0.0.0.0 127.0.0.1 224.0.0.1 10.0.0.256 010.0.0.2 1.2.3. 1.2.3 1.2.3.4.5 '1.2.3.4 --help' 'a.b.c.d'; do
	profile probe 1 alpha0 "$invalid" "$server_ip"
	check '' 0
	profile probe 1 alpha0 "$client_ip" "\"$invalid\""
	check '' 0
done
echo 'alpha-transit tests passed'
