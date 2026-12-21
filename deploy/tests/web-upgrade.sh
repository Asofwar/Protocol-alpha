#!/usr/bin/env bash
# Exercise the real update transaction in a temporary filesystem. No changes
# to installed services, network, credentials or the host's /var/lib.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-guard.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
export guard_root=$root
lib=$root/lib
store=$root/releases
mkdir -p "$lib/units" "$store" "$root/var/private/alpha-web" "$root/bin"
ln -s private/alpha-web "$root/var/alpha-web"
state=$root/var/private/alpha-web

cat >"$root/bin/systemctl" <<'SERVICE'
#!/bin/sh
echo "$*" >>"$guard_root/actions"
if [ "$*" = 'stop alpha-web.service' ] && [ -f "$guard_root/during-stop" ]; then
    touch "$guard_root/var/alpha-web/totp.json"
fi
if [ "$*" = 'start alpha-web.service' ] && [ -f "$guard_root/during-start" ]; then
    touch "$guard_root/var/alpha-web/passkeys.json"
    exit 1
fi
SERVICE
chmod 700 "$root/bin/systemctl"
sed -e "s|^conf=.*|conf=$lib|" deploy/runtime.sh >"$lib/runtime.sh"
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^lib=.*|lib=$lib|" -e "s|^store=.*|store=$store|" -e "s|^units=.*|units=$lib/units|" \
    -e "s|/usr/local/sbin/alphactl|$lib/alphactl.sh|g" -e "s|/var/lib/|$root/var/|g" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|" -e "s|/run/alpha-network|$root/network|g" \
    -e "s|== 0 ]]|== $EUID ]]|" -e "s|while \[\[ .f != / \]\]|while [[ \$f != $root ]]|" \
    deploy/upgrade.sh >"$lib/upgrade.sh"
chmod 700 "$lib/upgrade.sh"
# Never touch a live service, even if the paths or updater layout change.
grep -Fxq "export PATH=$root/bin:\$PATH" "$lib/upgrade.sh"
grep -Fxq "lib=$lib" "$lib/upgrade.sh"
grep -Fxq "store=$store" "$lib/upgrade.sh"
grep -Fxq "units=$lib/units" "$lib/upgrade.sh"
grep -Fq "$root/lock" "$lib/upgrade.sh"
echo alpha-web >"$lib/services"
printf 'a%.0s' {1..40} >"$lib/version"
touch "$lib"/{alpha,network.sh,transport.sh,alphactl.sh,restore.sh}
cat >"$lib/archive.sh" <<'ARCHIVE'
#!/bin/sh
if [ "$1" = stage ]; then cp "$guard_root/lib/version" "$guard_root/lib/services" "$4/"; fi
ARCHIVE
sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root/bin:\$PATH|" \
    -e "s|^lib=.*|lib=$lib|" -e "s|^conf=.*|conf=$lib|" \
    -e "s|/run/lock/alpha-console.lock|$root/lock|" -e "s|/run/alpha-network|$root/network|g" \
    -e "s|/etc/.alpha-restore|$root/.alpha-restore|g" deploy/restore.sh >"$lib/restore.sh"
grep -Fxq "export PATH=$root/bin:\$PATH" "$lib/restore.sh"
grep -Fxq "lib=$lib" "$lib/restore.sh"
grep -Fxq "conf=$lib" "$lib/restore.sh"
grep -Fq "$root/.alpha-restore" "$lib/restore.sh"
chmod 700 "$lib/restore.sh" "$lib/archive.sh"
for unit in deploy/units/*.service; do touch "$lib/units/${unit##*/}"; done
printf '%s\n' DynamicUser=yes StateDirectory=alpha-web StateDirectoryMode=0700 >"$lib/units/alpha-web.service"

build_admin() {
    local dir=$1
    shift
    {
        cat <<'ADMIN'
#!/bin/sh
if [ "$1" = check-archive ]; then exit 0; fi
if [ "$1" = swap-archive ]; then touch "$guard_root/swap"; exit 0; fi
[ "$1" = web-capabilities ] || exit 2
ADMIN
        if (($#)); then printf 'echo %s\n' "$@"; else echo 'exit 2'; fi
    } >"$dir/alpha-admin"
    chmod 700 "$dir/alpha-admin"
}
seal() { (cd "$1" && sha256sum alpha alpha-admin ./*.sh version units/*.service >SHA256SUMS); }
build_admin "$lib" totp-v1 passkeys-v1
cp -a "$lib" "$root/current"
printf 'b%.0s' {1..40} >"$root/current/version"
echo '# newer binary' >>"$root/current/alpha-admin"
seal "$root/current"
cp -a "$root/current" "$root/legacy"
build_admin "$root/legacy"
sed -i '/^# alpha-web-state-guard:/d' "$root/legacy/upgrade.sh"
echo DynamicUser=yes >"$root/legacy/units/alpha-web.service"
seal "$root/legacy"
reject() {
    : >"$root/actions"
    if "$@" >"$root/output" 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi
    grep -Fq 'панел' "$root/output" || { cat "$root/output"; exit 1; }
    test ! -s "$root/actions"
}

"$root/current/upgrade.sh" check-web
touch "$state/totp.json"
reject "$root/current/upgrade.sh" check-web
grep -Fq /alpha-web/totp.json "$root/output"
reject "$lib/upgrade.sh" update "$root/legacy"
"$lib/restore.sh" fixture >/dev/null
test -f "$root/swap"
test -f "$state/totp.json"
build_admin "$lib"
reject "$lib/restore.sh" fixture
reject "$lib/upgrade.sh" update "$root/current"
build_admin "$lib" totp-v1 passkeys-v1
cp -a "$root/legacy" "$store/previous"
reject "$lib/upgrade.sh" rollback
echo work.1234567890 >"$store/pending"
mkdir "$store/work.1234567890"
cp -a "$root/legacy" "$store/work.1234567890/before"
reject "$lib/upgrade.sh" rollback
test -s "$store/pending"
rm "$store/pending"

cp -a "$root/current" "$root/partial"
build_admin "$root/partial" totp-v1
seal "$root/partial"
touch "$state/passkeys.json"
rm "$root/var/alpha-web"
reject "$lib/upgrade.sh" update "$root/partial"
ln -s private/alpha-web "$root/var/alpha-web"
rm "$state/passkeys.json"
echo StateDirectory=elsewhere >>"$root/partial/units/alpha-web.service"
seal "$root/partial"
reject "$lib/upgrade.sh" update "$root/partial"
cp "$root/current/units/alpha-web.service" "$root/partial/units/"
rm "$state/totp.json"
sed -i '/^# alpha-web-state-guard:/d' "$root/partial/upgrade.sh"
seal "$root/partial"
reject "$lib/upgrade.sh" update "$root/partial"

# An administrator completed enrollment while the stop was in flight.
touch "$root/during-stop"
if "$lib/upgrade.sh" update "$root/legacy" >"$root/output" 2>&1; then exit 1; fi
test -f "$state/totp.json"
test ! -e "$store/pending"
grep -Fxq 'start alpha-web.service' "$root/actions"
"$lib/upgrade.sh" check-web
rm "$root/during-stop"
touch "$state/passkeys.json"
"$lib/upgrade.sh" update "$root/current" >/dev/null
cmp "$lib/version" "$root/current/version"
"$lib/upgrade.sh" rollback >/dev/null
test -f "$state/totp.json"
test -f "$state/passkeys.json"
# If the new service registered a passkey before failing, do not undo
# the update by running older code that would ignore the new factor.
rm "$state/passkeys.json"
build_admin "$lib" totp-v1
touch "$root/during-start"
: >"$root/actions"
if "$lib/upgrade.sh" update "$root/current" >"$root/output" 2>&1; then exit 1; fi
[[ $(grep -c '^stop alpha-web.service$' "$root/actions") == 1 ]]
cmp "$lib/alpha-admin" "$root/current/alpha-admin"
test -s "$store/pending"
test -f "$state/passkeys.json"
reject "$lib/upgrade.sh" rollback
rm "$root/during-start" "$state/passkeys.json"
"$lib/upgrade.sh" rollback >/dev/null
test ! -e "$store/pending"
rm "$state/totp.json"
"$lib/upgrade.sh" update "$root/legacy" >/dev/null
cmp "$lib/alpha-admin" "$root/legacy/alpha-admin"
echo 'Web authentication survives local updates and rollback. Incompatible packages rejected before stop.'
