#!/bin/sh
# shellcheck shell=dash
# shellcheck disable=SC1091,SC2034
# netifd starts and terminates one foreground alpha process per interface.
[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

proto_alpha_init_config() {
	no_device=1
	available=1
	local opt
	for opt in role key_id pq_id padding tunlink transport endpoint https_endpoint \
		https_framing path_id ca_file https_ca_der public_key pq_public_key psk_id \
		https_listen cert_file key_file peer_revision transit_public_key transit_pq_public_key; do
		proto_config_add_string "$opt"
	done
	for opt in listen_port udp_source_port keepalive mtu transit_port; do
		proto_config_add_int "$opt"
	done
	for opt in route_allowed_ips tls http2 tcp_bbr https_tcp_bbr; do
		proto_config_add_boolean "$opt"
	done
	proto_config_add_array 'addresses:list(string)'
	proto_config_add_array 'allowed_ips:list(string)'
	proto_config_add_defaults
}

proto_alpha_setup() {
	proto_run_command "$1" /usr/bin/alpha openwrt run "$1"
}

proto_alpha_teardown() {
	proto_kill_command "$1"
}

[ -n "$INCLUDE_ONLY" ] || add_protocol alpha
