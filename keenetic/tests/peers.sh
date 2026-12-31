#!/bin/sh
# Create both isolated networks and a point-to-point uplink in a fresh netns.
set -eu
if [ "$1" != --inside ]; then
    exec unshare -mn sh "$0" --inside "$(realpath "$1")"
fi
alpha=$2
umask 077
d=$(mktemp -d)
cd "$d"
server=
client=
other=
cleanup() {
    for pid in $server $client $other; do kill "$pid" 2>/dev/null || :; done
    wait
    rm -rf "$d"
}
trap cleanup EXIT
mount -t sysfs sysfs /sys
unshare -n sh -ec 'ip link set lo up; touch ready; exec sleep 90' &
other=$!
for _ in $(seq 1 100); do
    if [ -e ready ]; then break; fi
    sleep 0.05
done
test -e ready
remote() { nsenter -t "$other" -n "$@"; }
ip link set lo up
ip link add uplink type veth peer name client0 netns "$other"
ip addr add 192.0.2.1/30 dev uplink
ip link set uplink up
remote ip addr add 192.0.2.2/30 dev client0
remote ip link set client0 up
endpoint=192.0.2.1:27141
if [ "${FAMILY:-4}" = 6 ]; then
    ip -6 addr add 2001:db8::1/64 dev uplink nodad
    remote ip -6 addr add 2001:db8::2/64 dev client0 nodad
    endpoint='[2001:db8::1]:27141'
fi
manage() { "$alpha" keenetic --root "$d/store" "$@"; }
manage server --slot 1 --name Home --endpoint "$endpoint" --address 10.76.0.1/30
transport=udp
if [ "${HTTPS:-0}" = 1 ]; then
    transport=https
    tls_endpoint=192.0.2.1:27443
    if [ "${FAMILY:-4}" = 6 ]; then tls_endpoint='[2001:db8::1]:27443'; fi
    if manage issue --slot 1 --name Early --transport https -o early.toml 2>err; then exit 1; fi
    test ! -e early.toml
    if manage https --slot 1 --endpoint "$tls_endpoint" --private-ca 2>err; then exit 1; fi
    mkdir -m 700 store/tls-1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj '/CN=Lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
        -keyout ca.key -out ca.pem 2>openssl.log
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=lab.test' \
        -keyout store/tls-1/tls.key -out lab.csr 2>>openssl.log
    echo 'subjectAltName=IP:192.0.2.1,IP:2001:db8::1' >lab.ext
    openssl x509 -req -in lab.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -days 1 -extfile lab.ext -out store/tls-1/fullchain.pem 2>>openssl.log
    openssl x509 -in ca.pem -outform DER -out store/tls-1/ca.der
    manage https --slot 1 --endpoint "$tls_endpoint" --private-ca
    manage issue --slot 1 --name Both --transport auto -o both.toml
    grep -q '^endpoint =' both.toml
    grep -q '^https_endpoint =' both.toml
    manage revoke --slot 1 --id "$(manage peers --slot 1 | cut -f1)"
fi
manage issue --slot 1 --name Phone --transport "$transport" -o phone.toml
if [ "$transport" = https ]; then
    if grep -q '^endpoint =' phone.toml; then exit 1; fi
    grep -q '^https_ca_der =' phone.toml
fi
test "$(stat -c %a phone.toml)" = 600
if manage issue --slot 1 --name Extra -o extra.toml 2>err; then exit 1; fi
test ! -e extra.toml
grep -q 'subnet is full' err
if grep '_private_key\|^private_key' phone.toml | cut -d '"' -f2 | grep -Ff - store/slot-1/profile.json; then exit 1; fi
manage import --slot 0 --name Phone <phone.toml
id=$(manage peers --slot 1 | awk '$2=="10.76.0.2" {print $1}')
test -n "$id"
mkfifo control
up() {
    "$alpha" keenetic --root "$d/store" start --slot 1 --monitor <control >sessions 2>server.log &
    server=$!
    exec 7>control
    for _ in $(seq 1 100); do
        if ip addr show opkgtun1 2>/dev/null | grep -qF 10.76.0.1/30; then return; fi
        sleep 0.05
    done
    echo "Server was not ready" >&2
    exit 1
}
connect_client() {
    nsenter -t "$other" -n "$alpha" keenetic --root "$d/store" start --slot "$1" >client.log 2>&1 7>&- &
    client=$!
    for _ in $(seq 1 100); do
        if remote ip addr show "opkgtun$1" 2>/dev/null | grep -qF 10.76.0.2/32; then break; fi
        sleep 0.05
    done
    remote ip route add 10.76.0.1/32 dev "opkgtun$1"
}
stop() { kill "$1"; wait "$1" || :; }
snapshot() {
    lines=$(wc -l <sessions)
    printf '?' >&7
    for _ in $(seq 1 100); do
        if [ "$(wc -l <sessions)" -gt "$lines" ]; then
            tail -1 sessions >latest
            if grep -Eq 'key|endpoint|192\.0\.2|2001:db8' latest; then exit 1; fi
            return
        fi
        sleep 0.05
    done
    echo "Missing control response" >&2
    exit 1
}
stop_server() {
    exec 7>&-
    for _ in $(seq 1 100); do
        if ! ip link show opkgtun1 >/dev/null 2>&1; then break; fi
        sleep 0.05
    done
    if ip link show opkgtun1 >/dev/null 2>&1; then exit 1; fi
    wait "$server"
    server=
}
check() {
    for _ in 1 2 3 4; do
        if remote ping -n -q -c1 -W1 10.76.0.1 >/dev/null; then return; fi
    done
    echo "No reply over Alpha" >&2
    exit 1
}
up
snapshot
grep -q '"connected":false' latest
connect_client 0
check
snapshot
grep -q '"connected":true' latest
grep -Eq '"rx":[1-9]' latest
grep -Eq '"tx":[1-9]' latest
if manage revoke --slot 1 --id "$id" 2>err; then exit 1; fi
grep -Fq 'stop the saved profile' err
stop_server
manage revoke --slot 1 --id "$id"
test -z "$(manage peers --slot 1)"
up
snapshot
grep -Fq '"sessions":[]' latest
stop_server
if manage issue --slot 1 --name Replacement -o phone.toml 2>err; then exit 1; fi
test -z "$(manage peers --slot 1)"
manage issue --slot 1 --name Replacement --transport "$transport" -o new.toml
if manage revoke --slot 1 --id "$id" 2>err; then exit 1; fi
manage import --slot 2 --name Replacement <new.toml
up
stop "$client"
client=
connect_client 0
if remote ping -n -q -c2 -W1 10.76.0.1 >/dev/null; then exit 1; fi
snapshot
grep -q '"connected":false' latest
stop "$client"
client=
connect_client 2
check
echo "Keenetic: IPv${FAMILY:-4} uplink, $transport, real TUN traffic, revocation and replacement at the same IP OK"
