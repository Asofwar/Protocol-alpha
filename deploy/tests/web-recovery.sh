#!/usr/bin/env bash
# The CLI runs on a private pseudo-terminal against a temporary node, with
# a simulated token writer, service manager and HTTP readiness check.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-reset.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
conf=$root/conf
state=$root/var/private/alpha-web
mkdir -p "$conf" "$state" "$root/bin"
ln -s private/alpha-web "$root/var/alpha-web"
echo 'server 10.84.0.0/24 fd00::/64 0 0 0' >"$conf/network"
echo alpha-web >"$conf/services"
echo panel.example.org >"$conf/domain"
echo clients >"$conf/clients.json"
echo audit >"$state/audit.json"
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^conf=.*|conf=$conf|" -e "s|^lib=.*|lib=$root/bin|" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|g" -e "s|/var/lib|$root/var|g" \
    deploy/alphactl.sh >"$root/cli"
grep -Fxq "export PATH=$root/bin:\$PATH" "$root/cli"
grep -Fxq "conf=$conf" "$root/cli"
grep -Fxq "lib=$root/bin" "$root/cli"
grep -Fq "$root/lock" "$root/cli"
if grep -q '/var/lib' "$root/cli"; then exit 1; fi

cat >"$root/bin/alpha-admin" <<'ADMIN'
#!/bin/bash
set -eu
[[ $# == 1 && $1 == reset-tokens ]]
echo rotate >>"$fixture/log"
for key in admin metrics; do
    printf '%-43s' "private-$key-new" >"$fixture/conf/$key.next"
    mv -T "$fixture/conf/$key.next" "$fixture/conf/$key.token"
    if [[ -f $fixture/skipped ]]; then exit 0; fi
    if [[ -f $fixture/partial ]]; then
        echo private-output >&2
        exit 1
    fi
done
ADMIN
cat >"$root/bin/systemctl" <<'SYSTEMCTL'
#!/bin/bash
set -eu
echo "$*" >>"$fixture/log"
[[ ${!#} == alpha-web.service ]]
if [[ $1 == start && -f $fixture/always-fails ]]; then exit 1; fi
if [[ $1 == start && -f $fixture/start-fails ]]; then
    rm "$fixture/start-fails"
    exit 1
fi
SYSTEMCTL
cat >"$root/bin/curl" <<'CURL'
#!/bin/bash
set -eu
[[ ${!#} == http://127.0.0.1:8787/ ]]
if [[ -s $fixture/conf/domain ]]; then
    [[ $* == *'Host: panel.example.org'* && $* == *'X-Forwarded-Proto: https'* ]]
fi
if [[ -f $fixture/unready ]]; then rm "$fixture/unready"; exit 1; fi
echo ready >>"$fixture/log"
CURL
chmod 700 "$root/cli" "$root/bin/"*
populate() {
    for key in admin metrics; do printf '%-43s' "private-$key-old" >"$conf/$key.token"; done
    echo private-totp >"$state/totp.json"
    echo private-passkeys >"$state/passkeys.json"
}
intact() {
    for key in admin metrics; do printf '%-43s' "private-$key-old" | cmp - "$conf/$key.token"; done
    grep -Fxq private-totp "$state/totp.json"
    grep -Fxq private-passkeys "$state/passkeys.json"
}
rotated() {
    for key in admin metrics; do printf '%-43s' "private-$key-new" | cmp - "$conf/$key.token"; done
    grep -Fxq clients "$conf/clients.json"
}
run() {
    local answer=$1 command rc=0
    shift
    : >"$root/log"
    printf -v command '%q ' "$root/cli" "$@"
    printf '%s\n' "$answer" | env -i "fixture=$root" PATH=/usr/bin:/bin SHELL=/bin/bash \
        script -qec "$command" /dev/null >"$root/console" 2>&1 || rc=$?
    if grep -q 'private-' "$root/console"; then echo 'Unexpected credential output' >&2; exit 1; fi
    return "$rc"
}
reject() {
    if run да reset-access "$@"; then exit 1; fi
    test ! -s "$root/log"
}

populate
if echo да | "$root/cli" reset-access >"$root/console" 2>&1; then exit 1; fi
run нет reset-access
test ! -s "$root/log"
reject --yes
(exec 8>"$root/lock"; flock -sn 8; reject)
intact
mv "$conf/domain" "$root/domain"
reject
mv "$root/domain" "$conf/domain"

# Neither an unexpected state link nor a link replacing a factor is followed.
ln -sfn "$root" "$root/var/alpha-web"
reject
ln -sfn private/alpha-web "$root/var/alpha-web"
mv "$state/totp.json" "$root/external"
ln -s "$root/external" "$state/totp.json"
reject
rm "$state/totp.json"
mv "$root/external" "$state/totp.json"
ln "$conf/admin.token" "$root/extra-link"
reject
rm "$root/extra-link"
chmod 755 "$state"
reject
chmod 700 "$state"
intact

for failure in partial skipped start-fails unready; do
    touch "$root/$failure"
    if run да reset-access; then exit 1; fi
    grep -Fxq ready "$root/log"
    intact
    rm -f "$root/$failure"
done
touch "$root/always-fails"
rc=0
run да reset-access || rc=$?
[[ $rc == 2 ]]
intact
grep -Fq 'Сброс не завершён' "$root/console"
rm "$root/always-fails"
run да reset-tokens
# A leaked key may have been used to add a passkey: say that it stays.
grep -Fq 'Ключи доступа устройств и одноразовые коды продолжат действовать' "$root/console"
grep -Fq 'sudo alphactl reset-access' "$root/console"
rotated
test -f "$state/totp.json"
test -f "$state/passkeys.json"
populate
if ((EUID == 0)); then chown -R 65534:65534 "$state"; fi
run да reset-access
rotated
[[ ! -e $state/totp.json && ! -e $state/passkeys.json ]]
grep -Fxq audit "$state/audit.json"
if ((EUID == 0)); then chown -R 0:0 "$state"; fi
[[ $(head -1 "$root/log") == 'stop alpha-web.service' ]]
grep -Fxq 'start alpha-web.service' "$root/log"
grep -Fxq ready "$root/log"
# Direct, private-only and missing state, without an HTTPS domain.
: >"$conf/domain"
rm "$root/var/alpha-web"
populate
run да reset-access
rotated
mv "$state" "$root/var/alpha-web"
state=$root/var/alpha-web
populate
run да reset-access
rotated
mv "$state" "$root/saved"
rm "$conf/metrics.token"
run да reset-access
rotated
echo 'SSH consent, lock, state confinement, credential rotation and rollback OK'
