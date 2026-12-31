#!/bin/sh
# TLS and access checks in a disposable LAN. Never print the login token.
set -eu
if [ "$1" != --inside ]; then
    exec unshare -mn sh "$0" --inside "$(realpath "$1")"
fi
alpha=$2
tests=$(dirname "$(realpath "$0")")
umask 077
d=$(mktemp -d)
cd "$d"
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait; fi
    rm -rf "$d"
}
trap cleanup EXIT
mount -t sysfs sysfs /sys
# The mount belongs only to this test's private mount namespace.
if [ -n "${QR_TOOL:-}" ]; then
    cp "$QR_TOOL" ./encoder
    mount -t tmpfs tmpfs /opt
    mkdir /opt/bin
    cp ./encoder /opt/bin/qrencode
fi
ip link set lo up
ip addr add 192.168.90.1/24 dev lo
manage() { "$alpha" keenetic --root "$d/store" "$@"; }
manage server --slot 1 --name Home --address 10.71.1.1/24 --endpoint 192.168.90.1:27416
manage issue --slot 1 --name Phone -o phone.toml
manage import --slot 0 --name Client <phone.toml
manage autostart --slot 1 --enabled true
for bad in 0.0.0.0:9473 192.168.90.1:9473 192.0.2.1:9473 '[::]:9473'; do
    if timeout 3 "$alpha" keenetic --root "$d/store" panel --listen "$bad" 2>err; then exit 1; fi
    grep -Eq 'choose a specific|requires --cert' err
done
test ! -e store/admin.key
base=http://127.0.0.1:9473
code() { curl -q -s --noproxy '*' --resolve router.test:9473:192.168.90.1 --max-time 15 -o answer -D headers -w '%{http_code}' "$@"; }
open_panel() {
    "$alpha" keenetic --root "$d/store" panel "$@" >log 2>&1 &
    pid=$!
    for _ in $(seq 1 150); do
        if [ "$(code "$base/api/status")" = 401 ]; then return; fi
        sleep 0.1
    done
    echo 'Missing authenticated endpoint' >&2
    exit 1
}
stop_panel() { kill "$pid"; wait "$pid"; pid=; }
printf '123\n' >store/service.pid
open_panel --managed
test "$(cat store/service.pid)" = "$pid"
test "$(stat -c %a store/service.pid)" = 600
for page in / /style.css /app.js /editor.js /native.js /devices.js /status.js /icon.svg; do
    test "$(code "$base$page")" = 200
    grep -iq 'frame-ancestors' headers
    grep -iq 'no-store' headers
    test -s answer
    if grep -qFf store/admin.key answer; then exit 1; fi
done
# #login and #panel set their own display, which would beat a plain [hidden] rule.
code "$base/style.css" >/dev/null
grep -Fxq '[hidden] { display:none !important }' answer
test "$(code -H 'Host: other.invalid' "$base/")" = 421
test "$(code -H 'Origin: http://other.invalid' "$base/app.js")" = 403
test "$(code "$base/admin.key")" = 401
test "$(code -X POST "$base/")" = 401
test "$(code "$base/?key=sample")" = 421
test "$(stat -c %a store/admin.key)" = 600
printf 'Authorization: Bearer %s\n' "$(cat store/admin.key)" >auth
test "$(code -H 'Authorization: Bearer invalid' "$base/api/status")" = 401
test "$(code -H @auth -H @auth "$base/api/status")" = 401
test "$(code -H @auth -H 'Origin: http://other.invalid' "$base/api/status")" = 403
test "$(code -H @auth -H 'Host: other.invalid' "$base/api/status")" = 421
test "$(code -H @auth "$base/api/status?bad=1")" = 421
for _ in $(seq 1 100); do
    test "$(code -H @auth "$base/api/status")" = 200
    if jq -e '.links[1].stats.sessions[0].connected == false' answer >/dev/null; then break; fi
    sleep 0.1
done
jq -e '.links[0].stats==null and .links[1].peers[0].name=="Phone" and .links[1].stats.rx!=null' answer >/dev/null
grep -iq 'cache-control: no-store' headers
grep -iq 'frame-ancestors' headers
if grep -qE 'private|public_key|https_path|https_ca|psk' answer || grep -qFf store/admin.key log answer; then exit 1; fi
openssl req -newkey rsa:2048 -x509 -nodes -days 1 -subj '/CN=router.test' \
    -addext 'subjectAltName=DNS:router.test' -keyout tls.key -out cert.pem 2>ssl.log
sh "$tests/actions.sh" "$base"
stop_panel
test ! -e store/service.pid
base=https://router.test:9473
export CURL_CA_BUNDLE="$d/cert.pem"
open_panel --listen 192.168.90.1:9473 --cert cert.pem --key tls.key --domain router.test
test "$(code -H @auth -H "Origin: $base" "$base/api/status")" = 200
test "$(code -H @auth -H 'Origin: http://router.test:9473' "$base/api/status")" = 403
test ! -e store/service.pid
stop_panel
echo "Keenetic: local-only default, restricted LAN TLS, authentication, origin and redaction OK"
