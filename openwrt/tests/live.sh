#!/bin/sh
# Only in a fresh disposable OpenWrt VM, after loading the Alpha netifd and rpcd plugins.
set -eu
[ "${ALPHA_DISPOSABLE_VM:-}" = 1 ] || exit 64
[ ! -e /etc/config/alpha_profiles ] && [ -z "$(uci changes)" ] || exit 65
for s in network.livesrv network.livetest network.livepeer firewall.livezone firewall.liverule; do
	if uci -q get "$s" >/dev/null; then exit 66; fi
done
umask 077
rpc() { ubus -S call luci.alpha "$@"; }
key() { rpc store "{\"kind\":\"$1\",\"value\":\"\"}" | jsonfilter -e '@.id'; }
pub() { rpc public "{\"id\":\"$1\"}" | jsonfilter -e '@.public_key'; }
connected() {
	rpc status '{}' | jsonfilter -e '@.interfaces.livesrv.peers[0].connected' | grep -qx true
}
s=$(key x25519)
c=$(key x25519)
sp=$(key pq)
cp=$(key pq)
cat >/etc/config/alpha_profiles <<'EOF'
config server 'livesrv'
	option pool '10.77.0.0/24'
	option dns '10.77.0.1'
	option endpoint '127.0.0.1:28422'
	option zone 'test_alpha'
	option lan_zone 'lan'
	option lan_subnet '192.168.1.0/24'
	list source_rule 'liverule'
EOF
uci batch <<EOF
set network.livesrv=interface
set network.livesrv.proto='alpha'
set network.livesrv.role='server'
set network.livesrv.listen_port='28422'
set network.livesrv.key_id='$s'
set network.livesrv.pq_id='$sp'
add_list network.livesrv.addresses='10.77.0.1/24'
set network.livepeer=alpha_livesrv
set network.livepeer.description='Permanent'
set network.livepeer.public_key='$(pub "$c")'
set network.livepeer.pq_public_key='$(pub "$cp")'
add_list network.livepeer.allowed_ips='10.77.0.2/32'
set network.livetest=interface
set network.livetest.proto='alpha'
set network.livetest.role='client'
set network.livetest.key_id='$c'
set network.livetest.pq_id='$cp'
set network.livetest.public_key='$(pub "$s")'
set network.livetest.pq_public_key='$(pub "$sp")'
set network.livetest.endpoint='127.0.0.1:28422'
add_list network.livetest.addresses='10.77.0.2/32'
add_list network.livetest.allowed_ips='10.78.0.0/24'
set firewall.livezone=zone
set firewall.livezone.name='test_alpha'
add_list firewall.livezone.network='livesrv'
set firewall.livezone.input='REJECT'
set firewall.livezone.output='ACCEPT'
set firewall.livezone.forward='REJECT'
set firewall.liverule=rule
set firewall.liverule.src='test_alpha'
set firewall.liverule.dest='wan'
set firewall.liverule.family='ipv4'
set firewall.liverule.target='ACCEPT'
add_list firewall.liverule.src_ip='10.77.0.2'
commit network
commit firewall
EOF
alpha openwrt check livesrv
alpha openwrt check livetest
ubus call network reload
for _ in $(seq 1 25); do
	ping -c1 -W1 10.78.0.1 >/dev/null 2>&1 || :
	if connected; then break; fi
	sleep 1
done
connected
index=$(cat /sys/class/net/livesrv/ifindex)
check_live() {
	if [ "$index" != "$(cat /sys/class/net/livesrv/ifindex)" ]; then
		echo 'Server restarted on client change' >&2
		exit 1
	fi
	connected
	ifstatus livesrv | jsonfilter -e '@.data.peers' | grep -qx "$1"
	rpc status '{}' | jsonfilter -e '@.interfaces.livesrv.peers[0].name' | grep -qx Permanent
}
echo 'Permanent client connected'
alpha openwrt check-access livesrv
for role in home guest; do
	set --
	[ "$role" != home ] || set -- --home
	alpha openwrt issue livesrv Test udp "$@" >/dev/null
	check_live 2
	id=$(rpc profiles '{}' | jsonfilter -e '@.servers[0].clients[0].id')
	test -n "$id"
	ip=$(uci get "network.$id.allowed_ips")
	if [ "$role" = home ]; then
		test "$ip" = 10.77.0.3/32
		test "$(uci get "firewall.$id.target")" = ACCEPT
	else
		test "$ip" = 10.77.0.4/32
	fi
	ip route show | grep -Fq "${ip%/*} dev livesrv"
	uci get firewall.liverule.src_ip | grep -Fq "${ip%/*}"
	alpha openwrt revoke livesrv "$id"
	check_live 1
	test "$(uci get firewall.liverule.src_ip)" = 10.77.0.2
	if uci -q get "firewall.$id" >/dev/null; then exit 1; fi
	if ip route show | grep -Fq "${ip%/*} dev livesrv"; then exit 1; fi
	echo "PASS $role live issue and revoke"
done

# A slow netifd startup must not roll back a valid profile. Keep the
# delay local to this disposable VM and the server under test.
handler=/lib/netifd/proto/alpha.sh
slow=$(mktemp)
sed "/^proto_alpha_setup() {/a\\
	if [ \"\$1\" = livesrv ]; then sleep 4; fi
" "$handler" >"$slow"
grep -q 'sleep 4' "$slow"
chmod 700 "$slow"
mount -o bind "$slow" "$handler"
trap 'umount "$handler"; rm -f "$slow"' EXIT

# Simulate the old service without a reload socket, only in this VM.
rm /var/run/alpha-netifd/.reload-livesrv
alpha openwrt issue livesrv Fallback udp >/dev/null
previous=$index
index=$(cat /sys/class/net/livesrv/ifindex)
test "$index" != "$previous"
ifstatus livesrv | jsonfilter -e '@.data.peers' | grep -qx 2
id=$(rpc profiles '{}' | jsonfilter -e '@.servers[0].clients[0].id')
test -n "$id"
alpha openwrt revoke livesrv "$id"
test "$index" = "$(cat /sys/class/net/livesrv/ifindex)"
ifstatus livesrv | jsonfilter -e '@.data.peers' | grep -qx 1
echo 'PASS fallback restart and subsequent live revoke'
