#!/bin/sh
# Run under an isolated PID 1 so a failed test cannot leave daemons behind.
set -eu
if [ "$1" != --inside ]; then
    exec unshare --mount --net --fork --pid --mount-proc sh "$0" --inside "$(realpath "$1")"
fi
test "$$" = 1
mount -t tmpfs tmpfs /opt
mount -t sysfs sysfs /sys
umask 077
ip link set lo up
ip addr add 192.168.90.1/24 dev lo
mkdir -p /opt/bin /opt/etc/init.d
install -m 755 "$2" /opt/bin/alpha
init=/opt/etc/init.d/S99protocol-alpha
install -m 755 "$(dirname "$0")/../S99protocol-alpha" "$init"
cd /opt
root=/opt/etc/alpha-keenetic
pidfile=$root/service.pid
local_url=http://127.0.0.1:9473
"$init" start
"$init" status
pid=$(cat "$pidfile")
"$init" start
test "$(cat "$pidfile")" = "$pid"
curl -qfsS --noproxy '*' --max-time 3 "$local_url/" | grep -q 'Protocol Alpha'
cp "$root/admin.key" key
"$init" stop
test ! -e "$pidfile"
sleep 60 &
other=$!
echo "$other" >"$pidfile"
"$init" stop
kill -0 "$other"
touch "$root/disabled"
"$init" start
if "$init" check; then exit 1; fi
rm "$root/disabled"
printf '%s\n' '192.168.90.1:9473' 'router.test' >"$root/panel.https"
if "$init" start; then exit 1; fi
if curl -qs --noproxy '*' --max-time 3 "$local_url/" >/dev/null; then exit 1; fi
openssl req -newkey rsa:2048 -x509 -nodes -days 1 -subj '/CN=router.test' \
    -addext 'subjectAltName=DNS:router.test' -keyout "$root/tls.key" -out "$root/fullchain.pem" 2>/dev/null
"$init" start
curl -qfsS --cacert "$root/fullchain.pem" --noproxy '*' --max-time 3 \
    --resolve router.test:9473:192.168.90.1 https://router.test:9473/ | grep -q 'Protocol Alpha'
"$init" restart
cmp key "$root/admin.key"
"$init" stop
kill -0 "$other"
echo 'Keenetic: managed service, stale PID, HTTPS and key persistence OK'
