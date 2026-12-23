#!/usr/bin/env bash
# `alphactl update-caddy` against a temporary node: the repository, the
# service manager and the HTTPS listener are simulated.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-caddy.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
mkdir -p "$root/conf" "$root/bin" "$root/tmp"
echo 'server 10.84.0.0/24 fd00::/64 0 0 0' >"$root/conf/network"
printf 'alpha-web\nalpha-tls\n' >"$root/conf/services"
echo panel.example.org >"$root/conf/domain"
echo site >"$root/conf/Caddyfile"
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^conf=.*|conf=$root/conf|" -e "s|^lib=.*|lib=$root/bin|" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|g" -e "s|/var/tmp|$root/tmp|g" \
    deploy/alphactl.sh >"$root/cli"
if grep -q '/var/tmp' "$root/cli"; then exit 1; fi

# A build of Caddy that knows its version and refuses a bad site file.
caddy() {
    # shellcheck disable=SC2016
    printf '#!/bin/sh\n[ "$1" = version ] && { echo "v%s h1:abc="; exit; }\n[ "$1 $3" = "validate %s/conf/Caddyfile" ] && [ ! -e %s/invalid ]\n' \
        "$1" "$root" "$root"
}
cat >"$root/bin/apt-get" <<'APT'
#!/bin/bash
set -eu
echo "apt $*" >>"$fixture/log"
if [[ $* == 'download caddy' ]]; then
    [[ $PWD == "$fixture/tmp/"* && ! -e $fixture/offline ]]
    cp "$fixture/repository" caddy_1_amd64.deb
fi
APT
cat >"$root/bin/dpkg-deb" <<'DPKG'
#!/bin/bash
set -eu
[[ $1 == -x && $2 == ./caddy_1_amd64.deb ]]
mkdir -p "$3/usr/bin"
install -m 755 "$2" "$3/usr/bin/caddy"
DPKG
cat >"$root/bin/systemctl" <<'SYSTEMCTL'
#!/bin/bash
set -eu
echo "$*" >>"$fixture/log"
[[ ${!#} == alpha-tls.service ]]
# The service of a broken build starts and does not listen.
if [[ $1 == restart ]]; then "$fixture/bin/caddy" version >"$fixture/running"; fi
SYSTEMCTL
cat >"$root/bin/curl" <<'CURL'
#!/bin/bash
set -eu
[[ ${!#} == http://panel.example.org/ && $* == *'panel.example.org:80:127.0.0.1'* ]]
if grep -q v2.9.0 "$fixture/running"; then exit 7; fi
echo '308 https://panel.example.org/'
CURL
printf '#!/bin/sh\necho LISTEN\n' >"$root/bin/ss"
chmod 700 "$root/cli" "$root/bin/"*

run() {
    local rc=0 command
    : >"$root/log"
    printf -v command '%q ' "$root/cli" "$@"
    printf 'да\n' | env -i "fixture=$root" PATH=/usr/bin:/bin SHELL=/bin/bash \
        script -qec "$command" /dev/null >"$root/console" 2>&1 || rc=$?
    # Nothing of the download stays behind.
    [[ -z $(ls -A "$root/tmp") && ! -e $root/bin/caddy.next && ! -e $root/bin/caddy.previous ]]
    return "$rc"
}
installed() { [[ $("$root/bin/caddy" version) == "v$1 "* ]]; }
caddy 2.6.2 >"$root/bin/caddy"
chmod 755 "$root/bin/caddy"

caddy 2.6.2 >"$root/repository"
run update-caddy
installed 2.6.2
grep -Fq 'нет более новой' "$root/console"
if grep -q restart "$root/log"; then exit 1; fi

caddy 2.8.4 >"$root/repository"
touch "$root/offline"
if run update-caddy; then exit 1; fi
installed 2.6.2
rm "$root/offline"
# A site file the new version does not take never reaches the service.
touch "$root/invalid"
if run update-caddy; then exit 1; fi
installed 2.6.2
if grep -q restart "$root/log"; then exit 1; fi
rm "$root/invalid"

run update-caddy
installed 2.8.4
[[ $(stat -c %a "$root/bin/caddy") == 755 ]]
grep -Fq '2.6.2' "$root/console"
grep -Fq '2.8.4' "$root/console"
grep -Fq 2.8.4 "$root/running"

caddy 2.9.0 >"$root/repository"
if run update-caddy; then exit 1; fi
installed 2.8.4
grep -Fq 2.8.4 "$root/running"
grep -Fq 'Вновь работает прежняя' "$root/console"

: >"$root/conf/domain"
if run update-caddy; then exit 1; fi
installed 2.8.4
echo 'Caddy update, unchanged version, bad site file and rollback OK'
