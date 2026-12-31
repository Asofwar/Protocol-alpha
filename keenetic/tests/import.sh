#!/bin/sh
# Use only ephemeral keys and a private network namespace.
set -eu
if [ "$1" != --inside ]; then
    exec unshare -n sh "$0" --inside "$(realpath "$1")"
fi
alpha=$2
umask 077
d=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait; fi
    rm -rf "$d"
}
trap cleanup EXIT
cd "$d"
ip link set lo up
"$alpha" genkey -o client
"$alpha" genkey -o server
"$alpha" genpsk -o shared
cat >app.toml <<EOF
[interface]
private_key = "$(cat client)"
address = ["10.86.3.2/24"]
dns = ["10.86.3.1"]
[[peer]]
public_key = "$("$alpha" pubkey <server)"
psk = "$(cat shared)"
endpoint = "127.0.0.1:29661"
allowed_ips = ["0.0.0.0/0"]
EOF

import() {
    "$alpha" keenetic --root "$d/store" import --slot "$1" --name 'Мой роутер'
}
import 3 <app.toml >out
cmp client store/slot-3/key
cmp shared store/slot-3/psk
if grep -qF -f client -f shared store/slot-3/profile.json out; then exit 1; fi
for dir in store store/slot-3; do
    test "$(stat -c %a "$dir")" = 700
done
for file in store/slot-3/*; do
    test "$(stat -c %a "$file")" = 600
done
if import 3 <app.toml 2>err; then exit 1; fi
grep -Fq 'occupied' err
sed '/^address/a included_apps = ["org.example.app"]' app.toml >filtered
if import 4 <filtered 2>err; then exit 1; fi
grep -Fq 'app filters' err
if import 4 <client 2>err; then exit 1; fi
if grep -qF -f client err; then exit 1; fi
test ! -e store/slot-4
chmod 755 store
if import 4 <app.toml 2>err; then exit 1; fi
chmod 700 store
ln -s slot-3 store/slot-4
if "$alpha" keenetic start --root "$d/store" --slot 4 2>err; then exit 1; fi
grep -Fq 'private storage' err
"$alpha" keenetic start --root "$d/store" --slot 3 >out 2>&1 &
pid=$!
for _ in $(seq 1 80); do
    if ip addr show opkgtun3 2>/dev/null | grep -qF '10.86.3.2/32'; then break; fi
    sleep 0.1
done
ip addr show opkgtun3 | grep -qF '10.86.3.2/32'
test -z "$(ip route show default)"
echo "Keenetic: app import, file protection, refused overwrite and saved client OK"
