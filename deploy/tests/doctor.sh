#!/usr/bin/env bash
# No root privileges, host sysctls or live services are needed.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d "${TMPDIR:-/tmp}/alpha-doctor.XXXXXXXXXX")
trap 'rm -rf --one-file-system -- "$root"' EXIT
echo 'server 10.84.0.0/24 fd00::/64 0 0 0' >"$root/network"
echo alpha-network >"$root/services"
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root|" \
    -e "s|^conf=.*|conf=$root|" -e "s|^lib=.*|lib=$root|" \
    -e "s|/proc/sys/net/ipv4|$root|g" -e "s|/run/lock/alpha-console.lock|$root/lock|g" \
    deploy/alphactl.sh >"$root/cli"
grep -Fxq "export PATH=$root" "$root/cli"
grep -Fxq "conf=$root" "$root/cli"
grep -Fxq "lib=$root" "$root/cli"
ln -s "$(command -v awk)" "$root/awk"
cat >"$root/systemctl" <<'SERVICE'
#!/bin/bash
[[ $* == 'is-active --quiet alpha-network.service' && ! -f $0.down ]]
SERVICE
cat >"$root/alpha-admin" <<'ADMIN'
#!/bin/bash
[[ $# == 1 && $1 == doctor ]] || exit 22
echo observed
exit "${observer_rc:-0}"
ADMIN
chmod 700 "$root/"{alpha-admin,systemctl}
doctor() { bash "$root/cli" doctor "$@" >"$root/log" 2>&1; }
expect() { grep -Fq -- "$1" "$root/log" || { cat "$root/log"; exit 1; }; }

printf '4096\t131072\t6291456\n' >"$root/tcp_rmem"
echo '4096 16384 4194304' >"$root/tcp_wmem"
doctor
expect 'tcp_rmem · приём · 4096 / 131072 / 6291456'
expect 'tcp_wmem · отправка · 4096 / 16384 / 4194304'
expect observed
if grep -Fq 'Мбит/с' "$root/log"; then exit 1; fi
doctor --rtt-ms 40
expect 'RTT 40 мс'
expect '6291456 · 1258,29 Мбит/с'
expect '4194304 · 838,86 Мбит/с'
for ms in 0.5 0,5; do
    doctor --rtt-ms "$ms"
    expect '4194304 · 67108,86 Мбит/с'
done

reject() {
    if doctor "$@"; then exit 1; fi
    expect '--rtt-ms'
    if grep -Fq 'observed' "$root/log"; then exit 1; fi
}
reject --rtt-ms
reject --rtt 40
reject --rtt-ms 40 extra
for ms in '' 0 0.000 0.0001 -1 +4 1e3 60000.001 60001 88888888888888888888 '4+5' "\$(exit 0)"; do
    reject --rtt-ms "$ms"
done

printf '4096\t131072\t6291456\n' | cmp - "$root/tcp_rmem"
echo '4096 16384 4194304' | cmp - "$root/tcp_wmem"
[[ ! -e $root/lock ]]
rm "$root/tcp_rmem"
doctor --rtt-ms 0.001
expect 'tcp_rmem · приём · нет данных'
expect '4194304 · 33554432,00 Мбит/с'
echo '4096 4096 4096' >"$root/tcp_rmem"
echo '4096 4096 2147483647' >"$root/tcp_wmem"
doctor --rtt-ms 60000
expect '4096 · < 0,01 Мбит/с'
expect '2147483647 · 143,16 Мбит/с'
expect 'предел окна TCP'
echo '4096 131072 65536' >"$root/tcp_wmem"
doctor --rtt-ms 40
expect '4096 / 131072 / 65536 · расчёт недоступен'
for data in '' '1 2' '1 2 0' '1 2 3 4' '1 2 -4' '1 2 1e9' '1 2 2147483648' $'1 2 3\n4 5 6'; do
    echo "$data" >"$root/tcp_wmem"
    doctor --rtt-ms 10
    expect 'tcp_wmem · отправка · нет данных'
    expect observed
done
rm "$root/tcp_rmem" "$root/tcp_wmem"
doctor
expect observed
rc=0
observer_rc=23 doctor --rtt-ms 40 || rc=$?
[[ $rc == 23 ]]
touch "$root/systemctl.down"
if doctor; then exit 1; fi
expect 'Не работает служба alpha-network.'
echo 'TCP buffer diagnostics, RTT estimates, missing data and doctor status OK'
