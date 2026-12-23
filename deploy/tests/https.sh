#!/usr/bin/env bash
# `alphactl https on` and `off` on a temporary node with the real scripts and
# the real alpha-admin. The test sees the system through a private overlay,
# where only systemd, the list of ports and the HTTP client are stand-ins, so
# nothing outside changes. Needs root and `cargo build -p alpha-cli`.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
mounts=$(readlink /proc/self/ns/mnt)
if [[ -z ${1:-} ]]; then
    ((EUID==0)) || { echo 'Run with sudo.' >&2; exit 1; }
    exec unshare --mount --propagation private bash "$0" "$mounts"
fi
# The argument is the namespace that must stay as it is.
[[ $1 == mnt:* && $1 != "$mounts" ]] || { echo 'Run without arguments.' >&2; exit 1; }
root=$(mktemp -d /tmp/alpha-https.XXXXXXXXXX)
trap 'if [[ -n ${DEBUG:-} ]]; then cat "$fixture/console" "$fixture/log" >&2; fi; cd /; umount "$root/layers"; rm -rf --one-file-system -- "$root"' EXIT
export fixture=$root/layers/test
mkdir "$root/layers"
mount -t tmpfs layers "$root/layers"
mkdir "$fixture"
for dir in etc usr var; do
    mkdir "$root/layers/$dir" "$root/layers/$dir.work"
    mount -t overlay overlay -o "lowerdir=/$dir,upperdir=$root/layers/$dir,workdir=$root/layers/$dir.work" "/$dir"
    chmod 755 "/$dir"
done
mount -t tmpfs -o mode=755 run /run
mkdir -p /run/lock /run/alpha-console

conf=/etc/alpha-console
lib=/usr/local/lib/alpha-console
units=/etc/systemd/system
mkdir -p "$conf" "$units" /usr/local/sbin
install -d -m 755 "$lib"
install -m 755 "$repo"/deploy/{network,transport,restore,runtime,upgrade}.sh "${ALPHA_ADMIN:-$repo/target/debug/alpha-admin}" "$lib/"
install -m 755 "$repo/deploy/alphactl.sh" /usr/local/sbin/alphactl
# shellcheck disable=SC2016 # expanded by the stand-in itself
printf '#!/bin/sh\necho "archive $1" >>"$fixture/log"\nif [ "$1" = stage ]; then cp -a "$2/." "$4"; fi\n' >"$lib/archive.sh"
chmod 755 "$lib/archive.sh"
install -m 755 /bin/true "$lib/alpha"
install -m 644 "$repo"/deploy/units/*.service "$units/"
# The node was set up by a release without this service.
rm "$units/alpha-certificate.service"

cat >/usr/bin/systemctl <<'SYSTEMCTL'
#!/bin/bash
set -eu
echo "$*" >>"$fixture/log"
name=${!#}
case $1 in
    start)
        if [[ $name == alpha-managed@pa-users.service && $(</etc/alpha-console/domain) == *:* ]]; then
            [[ -e /run/on-alpha-certificate.service ]]
            # Broken once, the way back works.
            if [[ -e $fixture/broken ]]; then rm "$fixture/broken"; exit 1; fi
        fi
        touch "/run/on-$name" ;;
    stop)
        rm -f "/run/on-$name"
        # The agent may accept a change until it stops.
        if [[ $name == alpha-agent.service ]]; then echo late >/etc/alpha-console/change; fi ;;
    is-active) [[ -e /run/on-$name ]] ;;
    enable) touch "$fixture/enabled-$name"; [[ -s /etc/systemd/system/$name ]] ;;
    disable) rm -f "$fixture/enabled-$name" ;;
esac
SYSTEMCTL
cat >/usr/bin/ss <<'SS'
#!/bin/bash
port=${!#}; port=${port##*:}
panel=443
address=$(</etc/alpha-console/domain)
if [[ $address == *:* ]]; then
    panel=${address##*:}
    if [[ -e /run/on-alpha-managed@pa-users.service && $port == 443 ]]; then echo LISTEN; fi
fi
if [[ -e /run/on-alpha-tls.service && $port == "$panel" ]] || grep -qxs "$port" "$fixture/busy"; then echo LISTEN; fi
SS
cat >/usr/bin/systemd-run <<'RUN'
#!/bin/bash
while [[ $1 == --* ]]; do shift; done
exec "$@"
RUN
cat >/usr/bin/curl <<'CURL'
#!/bin/bash
[[ ${!#} != http://127.0.0.1:8787/ || $* == *"Host: $(</etc/alpha-console/domain) "* ]]
CURL
chmod 755 /usr/bin/{systemctl,ss,systemd-run,curl}
python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/run/alpha-console/control.sock")'

admin() { "$lib/alpha-admin" "$@"; }
admin init --role entry --endpoint 192.0.2.2:51830 --next 192.0.2.2:8443 --dual \
    --domain panel.example.org </dev/null >"$fixture/invite"
install -m 600 "$fixture/invite" "$conf/next.invite"
printf 'a%.0s' {1..40} >"$conf/version"
services=(alpha-network alpha-managed@pa-down alpha-echo alpha-managed@pa-users alpha-agent alpha-web alpha-tls alpha-observer)
printf '%s\n' "${services[@]}" >"$conf/services"
for name in "${services[@]}"; do touch "/run/on-$name.service"; done
admin check-archive "$conf"

run() {
    local rc=0 command
    : >"$fixture/log"
    printf -v command '%q ' /usr/local/sbin/alphactl "$@"
    printf 'да\n' | SHELL=/bin/bash script -qec "$command" /dev/null >"$fixture/console" 2>&1 || rc=$?
    # Neither a copy of the keys nor a stopped service stays behind.
    [[ -z $(find /etc -maxdepth 1 -name '.alpha-restore.*') ]]
    if [[ -e $conf ]]; then
        while read -r name; do [[ -e /run/on-$name.service ]]; done <"$conf/services"
    fi
    return "$rc"
}
tree() { (cd "$conf" && find . -type f ! -name change -exec sha256sum {} + | sort -k2); }
untouched() {
    [[ $(tree) == "$before" && ! -e $fixture/enabled-alpha-certificate.service && ! -e $units/alpha-certificate.service ]]
}
before=$(tree)

# The port for the next server and a port of another program.
if run https on; then exit 1; fi
grep -q 'другой свободный порт' "$fixture/console"
untouched
if grep -q '^stop' "$fixture/log"; then exit 1; fi
echo 9443 >"$fixture/busy"
if run https on 9443; then exit 1; fi
grep -q 'Порт 9443 уже занят' "$fixture/console"
untouched
if grep -q '^stop' "$fixture/log"; then exit 1; fi
rm "$fixture/busy"
for port in 0 443 8787 09443 65536 6000 10080 '9443 --port'; do
    if run https on "$port"; then exit 1; fi
    untouched
done
# The installer has to know the same ports before it changes anything.
sed -n '/^panel_port_fits() {/,/^}/p' "$repo/deploy/setup.sh" >"$fixture/fits"
# shellcheck disable=SC1091
source "$fixture/fits"
for port in 443 1024 8443 9443 65535; do panel_port_fits "$port"; done
for port in 0 80 1023 8787 09443 65536 2049 5060 6000 6665 6669 10080 9443x; do
    if panel_port_fits "$port"; then exit 1; fi
done
echo 'Ports in use and invalid ports are refused before anything stops OK'

touch "$fixture/broken"
if run https on 9443; then exit 1; fi
[[ ! -e $fixture/broken ]]
grep -q '^archive seal' "$fixture/log"
grep -q 'прежн' "$fixture/console"
untouched
echo 'A failed start brings the old settings back OK'

# A package in a directory of root, as the build leaves it.
package() {
    local dir=/usr/local/lib/$1
    mkdir "$dir" "$dir/units"
    cp "$lib"/{alpha,alpha-admin,network.sh,transport.sh,archive.sh,restore.sh,runtime.sh,upgrade.sh} "$dir/"
    cp "$repo/deploy/alphactl.sh" "$dir/"
    cp "$repo"/deploy/units/*.service "$dir/units/"
    printf "$2%.0s" {1..40} >"$dir/version"
    if [[ -n ${3:-} ]]; then
        mv "$dir/alpha-admin" "$dir/alpha-admin.real"
        # shellcheck disable=SC2016 # expanded by the stand-in itself
        printf '#!/bin/sh\nif [ "$1" = certificate ]; then exit 1; fi\nexec "$0.real" "$@"\n' >"$dir/alpha-admin"
        chmod 755 "$dir/alpha-admin"
    fi
    # Every package has a program of its own, so an update restarts it.
    echo "$2" >>"$dir/alpha"
    chmod -R u=rwX,go=rX "$dir"
    (cd "$dir" && sha256sum {alpha,alpha-admin,version} ./*.sh units/* >SHA256SUMS)
}
upgrade() {
    local rc=0
    : >"$fixture/log"
    "$lib/upgrade.sh" "$@" >"$fixture/console" 2>&1 || rc=$?
    while read -r name; do [[ -e /run/on-$name.service ]]; done <"$conf/services"
    return "$rc"
}
package next b
package old c without
upgrade update /usr/local/lib/next
[[ ! -e $units/alpha-certificate.service && $(<"$conf/version") == bbbb* ]]
cp -a "$conf" "$fixture/before-switch"
before=$(tree)

run https on 9443
[[ $(<"$conf/domain") == panel.example.org:9443 && $(<"$conf/change") == late ]]
admin check-archive "$conf"
cmp "$repo/deploy/units/alpha-certificate.service" "$units/alpha-certificate.service"
[[ -e $fixture/enabled-alpha-certificate.service && $(stat -c %a "$units/alpha-certificate.service") == 644 ]]
grep -q '^\[https\]' "$conf/pa-users.toml"
grep -q 'https://panel.example.org:9443/' "$fixture/console"
for name in admin.token metrics.token next.invite clients.json pa-users.key; do
    [[ $(grep "/$name\$" <<<"$before") == "$(tree | grep "/$name\$")" ]]
done
run https
grep -q '9443' "$fixture/console"
echo 'HTTPS on: files, certificate service and unchanged keys OK'

# On the way back the file of the certificate service is already right.
on=$(tree)
touch "$fixture/broken"
if run https on 9445; then exit 1; fi
grep -q 'прежн' "$fixture/console"
[[ ! -e $fixture/broken && $(tree) == "$on" ]]
touch "$fixture/broken"
if upgrade rollback; then exit 1; fi
grep -q 'Вновь работает прежняя версия' "$fixture/console"
[[ ! -e $fixture/broken && $(tree) == "$on" ]]
echo 'A failed change of the port and a failed update bring the node back OK'

# The release before this one was saved while HTTPS was off.
upgrade rollback
[[ $(<"$conf/version") == aaaa* && $(<"$conf/domain") == *:9443 ]]
cmp "$repo/deploy/units/alpha-certificate.service" "$units/alpha-certificate.service"
echo '# older' >>"$units/alpha-certificate.service"
upgrade update /usr/local/lib/next
cmp "$repo/deploy/units/alpha-certificate.service" "$units/alpha-certificate.service"
[[ $(stat -c %a "$units/alpha-certificate.service") == 644 ]]
grep -q '^start alpha-certificate.service' "$fixture/log"
if upgrade update /usr/local/lib/old; then exit 1; fi
grep -q 'alphactl https off' "$fixture/console"
if grep -q '^stop' "$fixture/log"; then exit 1; fi
echo 'HTTPS survives an update and a rollback, a release without it is refused OK'

mkdir -p /var/lib/alpha-certificate
run https off
untouched
[[ ! -e /var/lib/alpha-certificate ]]
echo 'HTTPS off restores the settings exactly OK'

# A backup made before the switch does not move the panel back.
# Tokens and the invitation are never in a backup.
run https on 9443
rm "$fixture/before-switch/"{change,admin.token,metrics.token,next.invite}
echo '["","Exit","","","","","","","",""]' >"$fixture/before-switch/labels.json"
run restore "$fixture/before-switch"
[[ $(<"$conf/domain") == panel.example.org:9443 && -e $conf/labels.json ]]
grep -q '^\[https\]' "$conf/pa-users.toml"
admin check-archive "$conf"
rm "$conf/labels.json"
sed 's/panel.example.org/other.example.org/' "$fixture/before-switch/domain" >"$fixture/domain"
cp "$fixture/domain" "$fixture/before-switch/domain"
if run restore "$fixture/before-switch"; then exit 1; fi
grep -q 'другой установке' "$fixture/console"
echo 'A backup from before the switch keeps the ports of today OK'

: >"$conf/domain"
if run https on 9443; then exit 1; fi
grep -q 'домен' "$fixture/console"
echo 'A node without a domain is refused OK'

# A power cut in the middle of `https off` leaves the service behind.
printf panel.example.org >"$conf/domain"
sed -i '/^alpha-certificate$/d' "$conf/services"
install -m 644 "$repo/deploy/units/alpha-certificate.service" "$units/"
touch "$fixture/enabled-alpha-certificate.service"
echo 'alpha-console:x:989:' >>/etc/group
run remove
[[ ! -e $conf && ! -e $units/alpha-certificate.service && ! -e $fixture/enabled-alpha-certificate.service ]]
echo 'Removal takes a leftover certificate service along OK'
